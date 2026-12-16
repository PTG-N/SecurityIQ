/** Helpers for vulnerability operations (decision 15). No React, so node --test can run them. */

export const DISPOSITIONS = [
  { id: 'accepted_risk', label: 'Accept risk', needsExpiry: true, detail: 'Hidden from open findings until it expires; reviewed again then.' },
  { id: 'false_positive', label: 'False positive', needsExpiry: false, detail: 'The match is wrong for this device (for example a backported fix).' },
  { id: 'fixed', label: 'Mark fixed', needsExpiry: false, detail: 'A claim: the next rescan or inventory must confirm it within the validation SLA.' },
  { id: 'open', label: 'Reopen', needsExpiry: false, detail: 'Back to open.' },
] as const;

export const STATUS_STYLE: Record<string, string> = {
  open: 'bg-red-50 text-red-700 border border-red-200',
  pending_validation: 'bg-amber-50 text-amber-800 border border-amber-200',
  remediating: 'bg-amber-50 text-amber-800 border border-amber-200',
  accepted: 'bg-slate-100 text-slate-700 border border-slate-300',
  false_positive: 'bg-slate-100 text-slate-700 border border-slate-300',
  resolved: 'bg-emerald-50 text-emerald-700 border border-emerald-200',
};

export const SLA_STYLE: Record<string, string> = {
  pending: 'text-slate-600', overdue: 'text-red-700 font-medium', validated: 'text-emerald-700', validated_late: 'text-amber-700', reopened: 'text-red-700',
};

export const COMPLETENESS_STYLE: Record<string, string> = {
  complete: 'text-emerald-700', incomplete: 'text-amber-700', failed: 'text-red-700', not_finished: 'text-sky-700', not_run: 'text-slate-500',
};

export function findingHref(key: string): string {
  return `/vulnerability/findings/${encodeURIComponent(key)}`;
}

export function deviceVulnHref(deviceId: string): string {
  return `/vulnerability/devices/${encodeURIComponent(deviceId)}`;
}

/** Body for PATCH findings/:key/disposition, or the reason the form is not ready. */
export function dispositionBody(d: string, reason: string, expiresAt: string): { body: Record<string, string> } | { error: string } {
  const spec = DISPOSITIONS.find((x) => x.id === d);
  if (!spec) return { error: 'Choose a disposition.' };
  if (reason.trim().length < 5) return { error: 'Give a reason (at least 5 characters).' };
  if (spec.needsExpiry && !expiresAt) return { error: 'Accepting a risk needs an expiry date.' };
  const body: Record<string, string> = { disposition: d, reason: reason.trim() };
  if (expiresAt && (d === 'accepted_risk' || d === 'false_positive')) body.expires_at = new Date(expiresAt).toISOString();
  return { body };
}

/** One line for a scan run's completeness. */
export function completenessText(c: { state: string; reasons?: string[] } | null | undefined): string {
  if (!c) return '—';
  const head = ({ complete: 'Complete', incomplete: 'Incomplete', failed: 'Failed', not_finished: 'Not finished', not_run: 'Did not run' } as Record<string, string>)[c.state] ?? c.state;
  return c.reasons?.length ? `${head}: ${c.reasons.join('; ')}` : head;
}

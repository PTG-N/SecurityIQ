/** Helpers for the Network scans section (decision 14). No React, so they can be unit-tested with node --test. */

export const NETSCAN_PROFILES = [
  { id: 'standard', label: 'Standard', detail: 'Discovery, ports, service versions, TLS, HTTP and weak-configuration checks.' },
  { id: 'discovery', label: 'Discovery', detail: 'Live hosts and open TCP ports only; no application payload.' },
  { id: 'tls-only', label: 'TLS only', detail: 'Discovery plus TLS versions, ciphers and certificates.' },
  { id: 'web', label: 'Web', detail: 'HTTP(S) ports only: headers, exposed admin consoles, directory listing, end-of-life servers. GET only, no credentials.' },
] as const;

export const JOB_STATUS_STYLE: Record<string, string> = {
  pending_approval: 'bg-amber-50 text-amber-800 border border-amber-200',
  approved: 'bg-sky-50 text-sky-700 border border-sky-200',
  active: 'bg-sky-50 text-sky-700 border border-sky-200',
  dispatched: 'bg-sky-50 text-sky-700 border border-sky-200',
  running: 'bg-sky-50 text-sky-700 border border-sky-200',
  completed: 'bg-emerald-50 text-emerald-700 border border-emerald-200',
  partial: 'bg-amber-50 text-amber-800 border border-amber-200',
  failed: 'bg-red-50 text-red-700 border border-red-200',
  refused: 'bg-red-50 text-red-700 border border-red-200',
  rejected: 'bg-slate-100 text-slate-600 border border-slate-200',
  expired: 'bg-slate-100 text-slate-600 border border-slate-200',
  cancelled: 'bg-slate-100 text-slate-600 border border-slate-200',
  disabled: 'bg-slate-100 text-slate-600 border border-slate-200',
  paused: 'bg-slate-100 text-slate-700 border border-slate-300',
  deleted: 'bg-slate-100 text-slate-500 border border-slate-200',
  queued: 'bg-sky-50 text-sky-700 border border-sky-200',
  collecting: 'bg-sky-50 text-sky-700 border border-sky-200',
};

/** "10.0.0.0/24, app01\n10.0.1.5" -> ["10.0.0.0/24", "app01", "10.0.1.5"]. */
export function splitTargets(s: string): string[] {
  return Array.from(new Set(s.split(/[\s,;]+/).map((t) => t.trim()).filter(Boolean)));
}

/** The API's problem detail, or the error message. */
export function errorText(err: unknown): string {
  const e = err as { problem?: { detail?: string; title?: string; message?: string | string[] }; message?: string };
  const p = e?.problem;
  const m = p?.detail ?? (Array.isArray(p?.message) ? p?.message.join('; ') : p?.message) ?? p?.title ?? e?.message;
  return String(m ?? 'Request failed');
}

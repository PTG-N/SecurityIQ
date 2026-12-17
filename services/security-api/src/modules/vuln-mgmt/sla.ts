/** Remediation-validation SLA (decision 15): hours from "claimed fixed" to proof. */
export interface SlaHours { critical: number; high: number; medium: number; low: number }

export const DEFAULT_SLA_HOURS: SlaHours = { critical: 72, high: 168, medium: 720, low: 2160 };

export function hoursFor(sla: SlaHours, severity: string): number {
  if (severity === 'critical') return sla.critical;
  if (severity === 'high') return sla.high;
  if (severity === 'medium' || severity === 'unknown') return sla.medium;
  return sla.low;
}

/**
 * Where one "fixed" claim stands: validated (with the time it took),
 * reopened, overdue or pending, against the SLA for its severity.
 */
export function slaFor(disposition: { set_at: string | Date }, severity: string, sla: SlaHours, validatedAt: string | Date | null, status: string, now = new Date()) {
  const claimed = new Date(disposition.set_at);
  const hours = hoursFor(sla, severity);
  const due = new Date(claimed.getTime() + hours * 3_600_000);
  let state: 'validated' | 'validated_late' | 'reopened' | 'overdue' | 'pending';
  if (validatedAt && new Date(validatedAt) >= claimed) state = new Date(validatedAt) <= due ? 'validated' : 'validated_late';
  else if (status === 'open') state = 'reopened';
  else state = now > due ? 'overdue' : 'pending';
  return {
    claimed_at: claimed.toISOString(), due_at: due.toISOString(), sla_hours: hours, state,
    validated_at: validatedAt ? new Date(validatedAt).toISOString() : null,
    hours_to_validate: validatedAt ? Math.round((new Date(validatedAt).getTime() - claimed.getTime()) / 360_000) / 10 : null,
  };
}

export function parseSla(body: Record<string, unknown>): SlaHours | { error: string } {
  const out: Partial<SlaHours> = {};
  for (const k of ['critical', 'high', 'medium', 'low'] as const) {
    const v = Number(body?.[`${k}_hours`]);
    if (!Number.isInteger(v) || v < 1 || v > 8760) return { error: `${k}_hours must be a whole number of hours, 1..8760` };
    out[k] = v;
  }
  const s = out as SlaHours;
  if (!(s.critical <= s.high && s.high <= s.medium && s.medium <= s.low)) return { error: 'a more severe finding cannot have a longer SLA: critical <= high <= medium <= low' };
  return s;
}

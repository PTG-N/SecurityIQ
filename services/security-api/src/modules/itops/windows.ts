/**
 * Maintenance windows (decision 15): validation, the `patch` policy section
 * they are published into, and "is a window open now" for dry-run plans.
 *
 * The agent's patch module refuses every INSTALL_PATCHES outside its
 * windows and when it has none (CONTRACTS.md `patch`), so publishing the
 * approved windows is what enforces them. Dependency-free.
 */
export const DAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'] as const;
const FULL: Record<string, string> = {
  monday: 'mon', tuesday: 'tue', wednesday: 'wed', thursday: 'thu', friday: 'fri', saturday: 'sat', sunday: 'sun',
};
const START_RE = /^([01][0-9]|2[0-3]):[0-5][0-9]$/;
const END_RE = /^(([01][0-9]|2[0-3]):[0-5][0-9]|24:00)$/;
const GROUP_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export interface WindowInput {
  name: string; deviceGroup: string | null; days: string[]; start: string; end: string; timezone: string; reason: string;
}
export interface WindowRow { days: string[]; start_time: string; end_time: string; timezone: string }

export function validTimezone(tz: string): boolean {
  if (tz === 'UTC') return true;
  if (!/^[A-Za-z_]+(\/[A-Za-z0-9_+-]+){0,2}$/.test(tz)) return false;
  try {
    new Intl.DateTimeFormat('en-GB', { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

/** Errors, or the normalised window. */
export function parseWindow(body: unknown): WindowInput | string[] {
  const b = (body && typeof body === 'object' ? body : {}) as Record<string, any>;
  const errors: string[] = [];
  const name = typeof b.name === 'string' ? b.name.trim() : '';
  if (!name || name.length > 120) errors.push('name must be 1-120 characters');
  let deviceGroup: string | null = null;
  if (b.device_group !== undefined && b.device_group !== null && b.device_group !== '') {
    if (typeof b.device_group !== 'string' || !GROUP_RE.test(b.device_group)) errors.push('device_group must match [a-z0-9._-]');
    else deviceGroup = b.device_group;
  }
  const rawDays: unknown[] = Array.isArray(b.days) ? b.days : [];
  let days: string[] = [];
  if (rawDays.length === 1 && rawDays[0] === '*') days = [...DAYS];
  else {
    for (const d of rawDays) {
      const v = typeof d === 'string' ? (FULL[d.toLowerCase()] ?? d.toLowerCase()) : '';
      if (!(DAYS as readonly string[]).includes(v)) { errors.push(`day "${String(d).slice(0, 12)}" must be mon..sun or *`); continue; }
      if (!days.includes(v)) days.push(v);
    }
    if (!days.length) errors.push('days must list at least one day (mon..sun) or ["*"]');
  }
  const start = String(b.start ?? '');
  const end = String(b.end ?? '');
  if (!START_RE.test(start)) errors.push('start must be HH:MM (24-hour)');
  if (!END_RE.test(end)) errors.push('end must be HH:MM or 24:00');
  if (start && start === end) errors.push('start and end must differ (end before start runs past midnight)');
  const timezone = typeof b.timezone === 'string' && b.timezone ? b.timezone : 'UTC';
  if (!validTimezone(timezone)) errors.push('timezone must be an IANA name such as Asia/Kolkata, or UTC');
  const reason = typeof b.reason === 'string' ? b.reason.trim() : '';
  if (reason.length > 500) errors.push('reason must be at most 500 characters');
  if (errors.length) return errors;
  days.sort((a, x) => DAYS.indexOf(a as any) - DAYS.indexOf(x as any));
  return { name, deviceGroup, days, start, end, timezone, reason };
}

/**
 * The `patch` section with `maintenance_windows` replaced by `windows`
 * (every other key kept as it was). All windows must share one timezone,
 * because the agent has one per section. With no window the key is removed:
 * the agent then refuses every install, which is the intended state after
 * the last window is revoked.
 */
export function composePatchSection(existing: string | undefined, windows: WindowRow[]): Record<string, unknown> | string {
  let section: Record<string, unknown> = {};
  if (existing && existing.trim()) {
    try {
      const parsed = JSON.parse(existing);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) section = parsed;
      else return 'the current patch section is not a JSON object';
    } catch {
      return 'the current patch section is not valid JSON';
    }
  }
  const zones = [...new Set(windows.map((w) => w.timezone))];
  if (zones.length > 1) return `approved windows of one device group must share one timezone; found ${zones.join(', ')}`;
  const out: Record<string, unknown> = { ...section };
  if (!windows.length) {
    delete out.maintenance_windows;
    return out;
  }
  out.timezone = zones[0];
  out.maintenance_windows = windows.map((w) => ({ days: w.days, start: w.start_time, end: w.end_time }));
  return out;
}

/** Local weekday (mon..sun) and minutes since midnight of `at` in `tz`. */
function localParts(at: Date, tz: string): { day: number; minutes: number } {
  const f = new Intl.DateTimeFormat('en-GB', { timeZone: tz, weekday: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  const parts = Object.fromEntries(f.formatToParts(at).map((p) => [p.type, p.value]));
  const day = DAYS.indexOf(String(parts.weekday).toLowerCase().slice(0, 3) as any);
  return { day, minutes: Number(parts.hour) * 60 + Number(parts.minute) };
}

const toMin = (hhmm: string) => Number(hhmm.slice(0, 2)) * 60 + Number(hhmm.slice(3, 5));

/** Is one of the windows open at `at`? Mirrors the agent: `days` names the day the window starts. */
export function windowOpen(windows: WindowRow[], at = new Date()): boolean {
  return windows.some((w) => {
    const { day, minutes } = localParts(at, w.timezone);
    const s = toMin(w.start_time);
    const e = toMin(w.end_time);
    const has = (d: number) => w.days.includes(DAYS[(d + 7) % 7]);
    if (e > s) return has(day) && minutes >= s && minutes < e;
    // Runs past midnight: open on the start day after `start`, or on the next day before `end`.
    return (has(day) && minutes >= s) || (has(day - 1) && minutes < e);
  });
}

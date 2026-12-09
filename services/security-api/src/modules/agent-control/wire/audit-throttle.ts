/**
 * Bounded, per-key audit throttle for events an unauthenticated caller can
 * trigger (refused enrolments, failed agent authentication). Each key emits
 * at most one record per window; the next record carries how many were
 * suppressed in between. Without it, anyone could fill a tenant's
 * hash-chained audit log (and its write path) with refusals.
 *
 * In-process, like the rate limiter: each API instance throttles on its own.
 */
export class AuditThrottle {
  private readonly seen = new Map<string, { windowStart: number; suppressed: number }>();
  private readonly windowMs: number;
  private readonly maxKeys: number;

  constructor(windowMs = 60_000, maxKeys = 10_000) {
    this.windowMs = windowMs;
    this.maxKeys = maxKeys;
  }

  /** Whether to write a record for `key` now, and how many were suppressed before it. */
  hit(key: string, nowMs: number = Date.now()): { emit: boolean; suppressed: number } {
    const s = this.seen.get(key);
    if (s && nowMs - s.windowStart < this.windowMs) {
      s.suppressed++;
      return { emit: false, suppressed: 0 };
    }
    const suppressed = s?.suppressed ?? 0;
    this.seen.delete(key);
    if (this.seen.size >= this.maxKeys) {
      for (const [k, v] of this.seen) if (nowMs - v.windowStart >= this.windowMs) this.seen.delete(k);
      if (this.seen.size >= this.maxKeys) this.seen.delete(this.seen.keys().next().value as string);
    }
    this.seen.set(key, { windowStart: nowMs, suppressed: 0 });
    return { emit: true, suppressed };
  }
}

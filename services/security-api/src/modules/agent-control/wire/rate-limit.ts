/**
 * Per-key token bucket. In-process: each API instance enforces its own share,
 * which bounds one device's load per instance without a shared store. A
 * fleet-wide limit belongs at the reverse proxy.
 */
export interface BucketConfig {
  /** Tokens added per second. */
  ratePerSecond: number;
  /** Bucket size (largest burst). */
  burst: number;
}

interface Bucket {
  tokens: number;
  updatedAt: number;
}

export class TokenBucketLimiter {
  private readonly buckets = new Map<string, Bucket>();
  private readonly cfg: BucketConfig;
  private readonly maxKeys: number;

  constructor(cfg: BucketConfig, maxKeys = 100_000) {
    this.cfg = cfg;
    this.maxKeys = maxKeys;
  }

  /** Take one token for `key`. Returns false when the caller must be refused. */
  take(key: string, nowMs: number = Date.now()): boolean {
    let b = this.buckets.get(key);
    if (!b) {
      if (this.buckets.size >= this.maxKeys) this.evict(nowMs);
      b = { tokens: this.cfg.burst, updatedAt: nowMs };
      this.buckets.set(key, b);
    }
    const elapsed = Math.max(0, nowMs - b.updatedAt) / 1000;
    b.tokens = Math.min(this.cfg.burst, b.tokens + elapsed * this.cfg.ratePerSecond);
    b.updatedAt = nowMs;
    if (b.tokens < 1) return false;
    b.tokens -= 1;
    return true;
  }

  /** Drop full (idle) buckets; if none are idle, drop the oldest. */
  private evict(nowMs: number): void {
    for (const [k, b] of this.buckets) {
      const refilled = b.tokens + (Math.max(0, nowMs - b.updatedAt) / 1000) * this.cfg.ratePerSecond;
      if (refilled >= this.cfg.burst) this.buckets.delete(k);
    }
    if (this.buckets.size >= this.maxKeys) {
      const oldest = this.buckets.keys().next().value;
      if (oldest !== undefined) this.buckets.delete(oldest);
    }
  }

  /**
   * Whole seconds until `key` has a token again (at least 1): the
   * Retry-After a refused caller is given.
   */
  retryAfterSeconds(key: string, nowMs: number = Date.now()): number {
    const b = this.buckets.get(key);
    if (!b) return 1;
    const tokens = Math.min(this.cfg.burst, b.tokens + (Math.max(0, nowMs - b.updatedAt) / 1000) * this.cfg.ratePerSecond);
    if (tokens >= 1) return 1;
    return Math.max(1, Math.ceil((1 - tokens) / this.cfg.ratePerSecond));
  }

  get size(): number {
    return this.buckets.size;
  }
}

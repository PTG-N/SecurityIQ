import { Injectable } from '@nestjs/common';

/**
 * In-process wake-up for held long polls.
 *
 * When a command is queued on THIS instance, the device's open poll returns
 * at once. Polls held by other API instances still pick it up at their next
 * periodic check (AGENT_SESSION_POLL_INTERVAL_MS), so correctness never
 * depends on this — only latency does.
 */
@Injectable()
export class AgentWakeupService {
  private readonly waiters = new Map<string, Set<() => void>>();

  private key(tenantId: string, deviceId: string): string {
    return `${tenantId}:${deviceId}`;
  }

  notify(tenantId: string, deviceId: string): void {
    const set = this.waiters.get(this.key(tenantId, deviceId));
    if (!set) return;
    for (const wake of [...set]) wake();
  }

  /** Resolve after `ms`, on notify, or on abort — whichever comes first. */
  wait(tenantId: string, deviceId: string, ms: number, signal?: AbortSignal): Promise<void> {
    if (ms <= 0 || signal?.aborted) return Promise.resolve();
    const key = this.key(tenantId, deviceId);
    return new Promise<void>((resolve) => {
      let set = this.waiters.get(key);
      if (!set) {
        set = new Set();
        this.waiters.set(key, set);
      }
      const done = () => {
        clearTimeout(timer);
        signal?.removeEventListener('abort', done);
        const s = this.waiters.get(key);
        if (s) {
          s.delete(done);
          if (s.size === 0) this.waiters.delete(key);
        }
        resolve();
      };
      const timer = setTimeout(done, ms);
      set.add(done);
      signal?.addEventListener('abort', done, { once: true });
    });
  }

  get waiting(): number {
    let n = 0;
    for (const s of this.waiters.values()) n += s.size;
    return n;
  }
}

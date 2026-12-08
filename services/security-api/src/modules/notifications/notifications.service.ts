import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { OutboxService } from '../../common/outbox/outbox.service';
import { OutboxEvent } from '../../entities/outbox-event.entity';

/**
 * Outbox → notification consumer.
 *
 * ── WHY THIS EXISTS ──────────────────────────────────────────────────────────
 * Nothing in SecurityIQ pushed a risk case to a human before this. `RiskService`
 * emitted `risk.assessed` on the transactional outbox and nothing subscribed to
 * it — a P1 sitting unacknowledged at 3am was invisible until someone next
 * opened the console. The outbox already gives every write an at-least-once,
 * transactionally-safe event; this is the one consumer that turns it into a
 * notification instead of leaving the seam empty.
 *
 * ── SEVERITY → CHANNEL, THE ACTUAL RULE ──────────────────────────────────────
 *   P1 / P2 (configurable via NOTIFY_PAGE_PRIORITIES) — page immediately, but
 *     only on a state CHANGE: the case just opened, or its priority moved.
 *     A stable, already-open P1 does not re-page on every reassessment — the
 *     console and its SLA clock are the source of truth for "still open",
 *     paging is for "something changed".
 *   P3 / P4 — never page. Batched into an hourly digest instead, so they are
 *     visible without waking anyone.
 *
 * ── FAILURE HANDLING ──────────────────────────────────────────────────────────
 * A failed webhook delivery re-throws so OutboxService's relay (every 10s)
 * retries it — that is the "at-least-once" contract the module's own comment
 * documents, and this handler honours it. But it gives up after
 * NOTIFY_MAX_ATTEMPTS rather than retrying forever: an endlessly-retried page
 * for a webhook that will never come back is worse than one missed page, and
 * a permanently wedged event would otherwise never leave the outbox table.
 *
 * ── UNCONFIGURED IS A NO-OP, NOT AN ERROR ────────────────────────────────────
 * No NOTIFY_WEBHOOK_URL means this consumer does nothing and lets the event be
 * marked delivered. Silence, not a retry loop, is correct for an integration
 * nobody has turned on yet.
 */

interface RiskAssessedPayload {
  caseKey: string;
  deviceId: string;
  residual: number;
  priority: 'P1' | 'P2' | 'P3' | 'P4';
  previousPriority: 'P1' | 'P2' | 'P3' | 'P4' | null;
  opened: boolean;
}

interface DigestItem {
  caseKey: string;
  deviceId: string;
  priority: string;
  residual: number;
}

@Injectable()
export class NotificationsService implements OnModuleInit {
  private readonly logger = new Logger('notifications');

  /**
   * In-process only — lost on restart, which is acceptable. A digest is a
   * convenience summary, not the record of truth; the risk_case table and its
   * SLA clocks are, and nothing here can lose a case, only delay a summary of
   * one that is already durably stored.
   */
  private digestBuffer: DigestItem[] = [];

  constructor(private readonly outbox: OutboxService) {}

  onModuleInit(): void {
    this.outbox.subscribe('risk.assessed', (event) => this.onRiskAssessed(event));
  }

  private webhookUrl(): string | null {
    return process.env.NOTIFY_WEBHOOK_URL || null;
  }

  /** Falls back to the page channel so a digest works with only one webhook set. */
  private digestWebhookUrl(): string | null {
    return process.env.NOTIFY_DIGEST_WEBHOOK_URL || this.webhookUrl();
  }

  private pagePriorities(): Set<string> {
    return new Set(
      (process.env.NOTIFY_PAGE_PRIORITIES ?? 'P1,P2')
        .split(',').map((s) => s.trim()).filter(Boolean),
    );
  }

  private maxAttempts(): number {
    return parseInt(process.env.NOTIFY_MAX_ATTEMPTS ?? '5', 10);
  }

  private async onRiskAssessed(event: OutboxEvent): Promise<void> {
    const {
      caseKey, deviceId, residual, priority, previousPriority, opened,
    } = event.payload as unknown as RiskAssessedPayload;

    if (this.pagePriorities().has(priority)) {
      const escalated = !opened && previousPriority !== null && previousPriority !== priority;
      if (!opened && !escalated) return; // stable, already-open — no action, no digest

      const url = this.webhookUrl();
      if (!url) return; // paging isn't configured; do not fall through to the digest either

      const verb = opened ? 'opened' : `changed ${previousPriority} → ${priority}`;
      const text = `🚨 *${priority}* risk case ${verb} — \`${caseKey}\` on \`${deviceId}\` `
        + `(residual ${residual.toFixed(0)})`;
      await this.deliver(url, text, event);
      return;
    }

    // P3/P4 — never paged, always summarised.
    this.digestBuffer.push({ caseKey, deviceId, priority, residual });
  }

  /** Runs hourly. Change the cron expression to move the digest cadence. */
  @Cron('0 * * * *')
  async flushDigest(): Promise<void> {
    if (!this.digestBuffer.length) return;
    const items = this.digestBuffer.splice(0, this.digestBuffer.length);

    const url = this.digestWebhookUrl();
    if (!url) return; // drained regardless — an unconfigured digest must not grow unbounded

    const lines = items
      .sort((a, b) => a.priority.localeCompare(b.priority))
      .map((i) => `• ${i.priority} \`${i.caseKey}\` on \`${i.deviceId}\` (residual ${i.residual.toFixed(0)})`);
    const text = `*SecurityIQ digest — ${items.length} case(s) since the last run*\n${lines.join('\n')}`;

    try {
      await this.post(url, text);
    } catch (err) {
      // A digest is a summary, not a record — losing one is a missed convenience,
      // not lost data, so this logs rather than retrying through the outbox.
      this.logger.error(`digest delivery failed, ${items.length} item(s) dropped: ${err}`);
    }
  }

  private async deliver(url: string, text: string, event: OutboxEvent): Promise<void> {
    try {
      await this.post(url, text);
    } catch (err) {
      if (event.attempts >= this.maxAttempts()) {
        this.logger.error(`giving up on event ${event.id} after ${event.attempts} attempt(s): ${err}`);
        return; // let OutboxService mark it delivered rather than retry forever
      }
      throw err; // OutboxService retries on its next relay tick (~10s)
    }
  }

  /** Slack-compatible `{text}` webhook body. Works as-is with Slack Incoming
   *  Webhooks; for Microsoft Teams, point NOTIFY_WEBHOOK_URL at a Power
   *  Automate "When a Teams webhook request is received" flow that reads the
   *  same `text` field, or an equivalent Slack-compatible connector. */
  private async post(url: string, text: string): Promise<void> {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) throw new Error(`webhook returned ${res.status}`);
  }
}

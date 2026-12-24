import { ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, OnModuleDestroy, Optional } from '@nestjs/common';
import { Interval } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { createHash } from 'crypto';
import { Readable } from 'node:stream';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { AgentArtifactReleaseService } from '../agent-control/agent-artifact-release.service';
import { bad, bindTenant, deviceId, intIn, isUuid, oneOf, optStr, reqStr, rowsOf, uuid } from '../soc/util';
import { FIELDS, Rule, RULE_SET_FORMAT, TACTICS, validateException } from './engine';
import { DetectionLibrary } from './library.provider';

export const DETECTION_RULES_KIND = 'ARTIFACT_KIND_DETECTION_RULES';
export const DOMAIN = 'edr_behaviour';
export const MAX_SHADOW_FP_RATE = 0.05;
export const MIN_SHADOW_SAMPLE = 30;
const PUBLISH_DEBOUNCE_MS = 30_000;
const actorOf = (p: Principal) => p.email ?? p.userId;
const RULE_ID_RE = /^SIQ-(WIN|LNX|ANY)-[A-Z][A-Z0-9]{1,5}-[0-9]{3}$/;
const ruleType = (r: Rule) => (!r.correlation ? 'atomic' : r.correlation.type === 'temporal_ordered' ? 'sequence' : 'threshold');

/** Next rule-set version: `1.<ms>`, strictly increasing (release versions are ordered). */
export function nextRuleSetVersion(last: string | null, now = Date.now()): string {
  let n = now;
  const prev = last && /^1\.(\d{1,18})$/.exec(last);
  if (prev && Number(prev[1]) >= n) n = Number(prev[1]) + 1;
  return `1.${n}`;
}

/**
 * Detection content (docs/agent/DETECTION-CONTENT.md 5): library and
 * per-tenant rule state, lifecycle with two-person activation, exceptions,
 * dispositions and the weekly false-positive review, ATT&CK coverage,
 * asset criticality, signed rule-set publishing and simulation runs.
 */
@Injectable()
export class DetectionContentService implements OnModuleDestroy {
  private readonly logger = new Logger('detection-content');
  private readonly dirty = new Map<string, number>();
  private publishing = false;
  private stopped = false;

  constructor(
    @InjectDataSource() private readonly ds: DataSource,
    private readonly ctx: TenantContext,
    private readonly audit: AuditService,
    private readonly lib: DetectionLibrary,
    @Optional() private readonly releases?: AgentArtifactReleaseService,
  ) {}

  onModuleDestroy() { this.stopped = true; }
  private get m(): EntityManager { return this.ctx.manager; }
  private requireLibrary() {
    if (!this.lib.loaded) throw new ConflictException(`detection library not available: ${this.lib.loadError}`);
  }

  // ── rule state ─────────────────────────────────────────────────────────────

  /** Library rules a tenant does not have yet arrive as draft; logic changes update the definition, never the status. */
  async ensureRules(m: EntityManager, tenantId: string) {
    if (!this.lib.loaded) return;
    const have: Array<{ rule_key: string; version: string; tests_passing: number; tests_total: number }> = await m.query(
      `SELECT rule_key, version, tests_passing, tests_total FROM detection_rule WHERE tenant_id = $1 AND domain = $2`, [tenantId, DOMAIN]);
    const by = new Map(have.map((r) => [r.rule_key, r]));
    for (const lr of this.lib.rules()) {
      const r = lr.compiled.rule;
      const t = this.lib.test(lr.id);
      const passing = t.passed ? t.cases : 0;
      const cur = by.get(lr.id);
      if (!cur) {
        await m.query(
          `INSERT INTO detection_rule (tenant_id, rule_key, name, version, status, domain, rule_type, severity, platforms, definition, explanation, created_by, tests_passing, tests_total)
           VALUES ($1, $2, $3, $4, 'draft', $5, $6, $7, $8, $9::jsonb, $10, 'library', $11, $12) ON CONFLICT (tenant_id, rule_key) DO NOTHING`,
          [tenantId, lr.id, r.title, String(r.version), DOMAIN, ruleType(r), r.severity, r.platforms, JSON.stringify(r), r.description, passing, t.cases]);
      } else if (cur.version !== String(r.version) || cur.tests_passing !== passing || cur.tests_total !== t.cases) {
        await m.query(
          `UPDATE detection_rule SET name = $3, version = $4, rule_type = $5, severity = $6, platforms = $7, definition = $8::jsonb, explanation = $9,
                  tests_passing = $10, tests_total = $11, updated_at = now() WHERE tenant_id = $1 AND rule_key = $2`,
          [tenantId, lr.id, r.title, String(r.version), ruleType(r), r.severity, r.platforms, JSON.stringify(r), r.description, passing, t.cases]);
      }
    }
  }

  /** Tenant lifecycle per rule id (library rules only). */
  async states(m: EntityManager, tenantId: string): Promise<Map<string, { status: string; approved_by: string | null; shadow_fpr: number | null; updated_at: string }>> {
    const rows: any[] = await m.query(
      `SELECT rule_key, status, approved_by, shadow_fpr, updated_at FROM detection_rule WHERE tenant_id = $1 AND domain = $2`, [tenantId, DOMAIN]);
    return new Map(rows.map((r) => [r.rule_key, { status: r.status, approved_by: r.approved_by, shadow_fpr: r.shadow_fpr === null ? null : Number(r.shadow_fpr), updated_at: r.updated_at }]));
  }

  private ruleOr404(id: unknown) {
    if (typeof id !== 'string' || !RULE_ID_RE.test(id)) bad('rule id must look like SIQ-WIN-EXEC-001');
    const r = this.lib.rule(id);
    if (!r) throw new NotFoundException(`rule ${id} is not in the detection library`);
    return r;
  }

  private async ruleStats(m: EntityManager, tenantId: string) {
    const hits: any[] = await m.query(
      `SELECT rule_id,
              count(DISTINCT anchor_event_key) FILTER (WHERE outcome IN ('raised', 'generation_off'))::int AS active_hits,
              count(DISTINCT anchor_event_key) FILTER (WHERE outcome = 'shadow')::int AS shadow_hits,
              count(DISTINCT anchor_event_key) FILTER (WHERE outcome = 'suppressed')::int AS suppressed,
              count(DISTINCT device_id)::int AS devices, max(occurred_at) AS last_hit_at
         FROM detection_content_hit WHERE tenant_id = $1 AND occurred_at > now() - interval '7 days' GROUP BY rule_id`, [tenantId]);
    const disp: any[] = await m.query(
      `SELECT rule_id, count(*)::int AS dispositioned, count(*) FILTER (WHERE disposition = 'false_positive')::int AS false_positives
         FROM detection_content_disposition WHERE tenant_id = $1 AND occurred_at > now() - interval '28 days' GROUP BY rule_id`, [tenantId]);
    const exc: any[] = await m.query(
      `SELECT rule_id, count(*)::int AS n FROM detection_content_exception
        WHERE tenant_id = $1 AND revoked_at IS NULL AND expires_at > now() GROUP BY rule_id`, [tenantId]);
    const pending: any[] = await m.query(
      `SELECT rule_id, id, requested_by, requested_at FROM detection_content_lifecycle_request WHERE tenant_id = $1 AND status = 'pending'`, [tenantId]);
    return {
      hits: new Map(hits.map((r) => [r.rule_id, r])), disp: new Map(disp.map((r) => [r.rule_id, r])),
      exc: new Map(exc.map((r) => [r.rule_id, r.n])), pending: new Map(pending.map((r) => [r.rule_id, r])),
    };
  }

  private ruleView(lr: ReturnType<DetectionLibrary['rules']>[number], st: any, stats: Awaited<ReturnType<DetectionContentService['ruleStats']>>) {
    const r = lr.compiled.rule;
    const h = stats.hits.get(lr.id), d = stats.disp.get(lr.id);
    const t = this.lib.test(lr.id);
    return {
      id: r.id, title: r.title, description: r.description, version: r.version, platforms: r.platforms,
      tactic: r.attack.tactic, technique: r.attack.technique, technique_name: r.attack.technique_name,
      severity: r.severity, confidence: r.confidence, type: ruleType(r), event_types: r.logsource.event_types,
      lifecycle: st?.status ?? 'draft', approved_by: st?.approved_by ?? null, lifecycle_changed_at: st?.updated_at ?? null,
      test: { status: t.passed ? 'passed' : 'failed', cases: t.cases, failures: t.failures.slice(0, 5) },
      hits_7d: { active: h?.active_hits ?? 0, shadow: h?.shadow_hits ?? 0, suppressed: h?.suppressed ?? 0, devices: h?.devices ?? 0, last_hit_at: h?.last_hit_at ?? null },
      fp_28d: { dispositioned: d?.dispositioned ?? 0, false_positives: d?.false_positives ?? 0,
        rate: d?.dispositioned ? Math.round((d.false_positives / d.dispositioned) * 10000) / 10000 : null },
      exceptions: stats.exc.get(lr.id) ?? 0,
      pending_request: stats.pending.get(lr.id) ?? null,
      supersedes: r.supersedes ?? [],
    };
  }

  async list(p: Principal, q: any) {
    this.requireLibrary();
    await this.ensureRules(this.m, p.tenantId);
    const technique = optStr(q?.technique, 'technique', 12);
    const tactic = q?.tactic ? oneOf(q.tactic, 'tactic', TACTICS) : undefined;
    const lifecycle = q?.lifecycle ? oneOf(q.lifecycle, 'lifecycle', ['draft', 'shadow', 'active', 'deprecated'] as const) : undefined;
    const platform = q?.platform ? oneOf(q.platform, 'platform', ['windows', 'linux', 'darwin'] as const) : undefined;
    const test = q?.test ? oneOf(q.test, 'test', ['passed', 'failed'] as const) : undefined;
    const text = optStr(q?.q, 'q', 100)?.toLowerCase();
    const states = await this.states(this.m, p.tenantId);
    const stats = await this.ruleStats(this.m, p.tenantId);
    const items = this.lib.rules().map((lr) => this.ruleView(lr, states.get(lr.id), stats)).filter((r) =>
      (!technique || r.technique === technique || r.technique.startsWith(`${technique}.`))
      && (!tactic || r.tactic === tactic) && (!lifecycle || r.lifecycle === lifecycle)
      && (!platform || r.platforms.includes(platform)) && (!test || r.test.status === test)
      && (!text || `${r.id} ${r.title} ${r.technique} ${r.technique_name}`.toLowerCase().includes(text)));
    const counts: Record<string, number> = { draft: 0, shadow: 0, active: 0, deprecated: 0 };
    for (const lr of this.lib.rules()) counts[states.get(lr.id)?.status ?? 'draft'] += 1;
    return { library_version: this.lib.version, total: this.lib.rules().length, lifecycle_counts: counts, items };
  }

  async get(p: Principal, id: string) {
    this.requireLibrary();
    const lr = this.ruleOr404(id);
    await this.ensureRules(this.m, p.tenantId);
    const states = await this.states(this.m, p.tenantId);
    const stats = await this.ruleStats(this.m, p.tenantId);
    const exceptions = await this.m.query(
      `SELECT id, field, op, value, reason, expires_at, created_by, created_at, revoked_by, revoked_at, revoke_reason
         FROM detection_content_exception WHERE tenant_id = $1 AND rule_id = $2 ORDER BY created_at DESC LIMIT 100`, [p.tenantId, id]);
    const requests = await this.m.query(
      `SELECT * FROM detection_content_lifecycle_request WHERE tenant_id = $1 AND rule_id = $2 ORDER BY requested_at DESC LIMIT 20`, [p.tenantId, id]);
    const recent = await this.m.query(
      `SELECT id, device_id, source, lifecycle, outcome, occurred_at, latency_ms, risk_score, alert_id, exception_id, evidence
         FROM detection_content_hit WHERE tenant_id = $1 AND rule_id = $2 ORDER BY occurred_at DESC LIMIT 50`, [p.tenantId, id]);
    return {
      ...this.ruleView(lr, states.get(id), stats),
      definition: lr.compiled.rule, falsepositives: lr.compiled.rule.falsepositives,
      test_cases: { fire: lr.test.fire.map((c) => c.name), benign: lr.test.benign.map((c) => c.name) },
      shadow_metrics: await this.shadowMetricsFor(this.m, p.tenantId, id),
      exceptions, requests, recent_hits: recent,
    };
  }

  async shadowMetricsFor(m: EntityManager, tenantId: string, id: string) {
    const [h] = await m.query(
      `SELECT count(DISTINCT anchor_event_key)::int AS hits, count(DISTINCT device_id)::int AS devices,
              min(occurred_at) AS first_at, max(occurred_at) AS last_at
         FROM detection_content_hit WHERE tenant_id = $1 AND rule_id = $2 AND lifecycle = 'shadow' AND outcome = 'shadow'
          AND occurred_at > now() - interval '30 days'`, [tenantId, id]);
    const [d] = await m.query(
      `SELECT count(*)::int AS dispositioned, count(*) FILTER (WHERE disposition = 'false_positive')::int AS false_positives,
              count(*) FILTER (WHERE disposition = 'true_positive')::int AS true_positives
         FROM detection_content_disposition WHERE tenant_id = $1 AND rule_id = $2 AND lifecycle = 'shadow' AND occurred_at > now() - interval '30 days'`,
      [tenantId, id]);
    const rate = d.dispositioned ? d.false_positives / d.dispositioned : null;
    return {
      rule_id: id, window_days: 30, hits: h.hits, devices: h.devices, first_at: h.first_at, last_at: h.last_at,
      dispositioned: d.dispositioned, false_positives: d.false_positives, true_positives: d.true_positives,
      fp_rate: rate === null ? null : Math.round(rate * 10000) / 10000,
      threshold: MAX_SHADOW_FP_RATE, sample_sufficient: d.dispositioned >= MIN_SHADOW_SAMPLE, min_sample: MIN_SHADOW_SAMPLE,
    };
  }

  async shadowMetrics(p: Principal, id: string) {
    this.requireLibrary();
    this.ruleOr404(id);
    return this.shadowMetricsFor(this.m, p.tenantId, id);
  }

  // ── lifecycle ──────────────────────────────────────────────────────────────

  private async transitionOne(m: EntityManager, p: Principal, id: string, to: string, reason: string) {
    this.ruleOr404(id);
    const [row] = await m.query(`SELECT status FROM detection_rule WHERE tenant_id = $1 AND rule_key = $2 AND domain = $3 FOR UPDATE`, [p.tenantId, id, DOMAIN]);
    if (!row) throw new NotFoundException(`rule ${id} has no state in this tenant`);
    const from = row.status as string;
    if (to === 'active') {
      if (from !== 'shadow') throw new ConflictException(`rule ${id} is ${from}: only a shadow rule can be proposed for active`);
      const test = this.lib.test(id);
      if (!test.passed) throw new ConflictException(`rule ${id} cannot be proposed for active: its test case fails`);
      const [pend] = await m.query(`SELECT id FROM detection_content_lifecycle_request WHERE tenant_id = $1 AND rule_id = $2 AND status = 'pending'`, [p.tenantId, id]);
      if (pend) throw new ConflictException(`rule ${id} already has a pending request ${pend.id}`);
      const metrics = await this.shadowMetricsFor(m, p.tenantId, id);
      const [req] = await m.query(
        `INSERT INTO detection_content_lifecycle_request (tenant_id, rule_id, from_status, to_status, reason, requested_by, metrics)
         VALUES ($1, $2, 'shadow', 'active', $3, $4, $5::jsonb) RETURNING *`, [p.tenantId, id, reason, actorOf(p), JSON.stringify(metrics)]);
      await this.audit.append(m, { tenantId: p.tenantId, actor: actorOf(p), action: 'detection_content.activation_requested', targetType: 'detection_rule', targetId: id,
        payload: { request_id: req.id, reason, metrics } });
      return { rule_id: id, from, to: 'active', status: 'pending_approval', request: req };
    }
    const allowed: Record<string, string[]> = { draft: ['shadow', 'deprecated'], shadow: ['draft', 'deprecated'], active: ['shadow', 'deprecated'], deprecated: ['draft'] };
    if (!(allowed[from] ?? []).includes(to)) {
      throw new ConflictException(`rule ${id} cannot move from ${from} to ${to}. Allowed: ${(allowed[from] ?? []).join(', ') || 'none'}${from === 'shadow' ? ', active (by request)' : ''}`);
    }
    await m.query(`UPDATE detection_rule SET status = $3, approved_by = CASE WHEN $3 = 'active' THEN approved_by ELSE NULL END, updated_at = now()
                    WHERE tenant_id = $1 AND rule_key = $2`, [p.tenantId, id, to]);
    await m.query(`UPDATE detection_content_lifecycle_request SET status = 'withdrawn', decided_at = now(), decision_note = $3
                    WHERE tenant_id = $1 AND rule_id = $2 AND status = 'pending'`, [p.tenantId, id, `rule moved to ${to}`]);
    await this.audit.append(m, { tenantId: p.tenantId, actor: actorOf(p), action: 'detection_content.rule_transitioned', targetType: 'detection_rule', targetId: id,
      payload: { from, to, reason } });
    return { rule_id: id, from, to, status: 'done' };
  }

  async transition(p: Principal, id: string, body: any) {
    this.requireLibrary();
    const to = oneOf(body?.to, 'to', ['draft', 'shadow', 'active', 'deprecated'] as const);
    const reason = reqStr(body?.reason, 'reason', 10, 1000);
    await this.ensureRules(this.m, p.tenantId);
    const r = await this.transitionOne(this.m, p, id, to, reason);
    this.markDirty(p.tenantId);
    return r;
  }

  async bulk(p: Principal, body: any) {
    this.requireLibrary();
    const to = oneOf(body?.to, 'to', ['draft', 'shadow', 'active', 'deprecated'] as const);
    const reason = reqStr(body?.reason, 'reason', 10, 1000);
    if (!Array.isArray(body?.rule_ids) || body.rule_ids.length === 0 || body.rule_ids.length > 500) bad('rule_ids must list 1-500 rule ids');
    const ids = [...new Set<string>(body.rule_ids)];
    ids.forEach((id) => this.ruleOr404(id));
    await this.ensureRules(this.m, p.tenantId);
    const results: any[] = [];
    for (const id of ids) {
      try {
        results.push(await this.m.transaction(async (t) => { await bindTenant(t, p.tenantId); return this.transitionOne(t, p, id, to, reason); }));
      } catch (err) {
        results.push({ rule_id: id, status: 'refused', reason: String((err as any)?.response?.message ?? (err as Error).message).slice(0, 300) });
      }
    }
    this.markDirty(p.tenantId);
    return { to, done: results.filter((r) => r.status !== 'refused').length, refused: results.filter((r) => r.status === 'refused').length, results };
  }

  async requests(p: Principal, q: any) {
    const status = oneOf(q?.status, 'status', ['pending', 'approved', 'rejected', 'withdrawn', 'all'] as const, 'pending');
    const rows = await this.m.query(
      `SELECT * FROM detection_content_lifecycle_request WHERE tenant_id = $1 AND ($2 = 'all' OR status = $2) ORDER BY requested_at DESC LIMIT 500`,
      [p.tenantId, status]);
    return { items: rows.map((r: any) => ({ ...r, title: this.lib.rule(r.rule_id)?.compiled.rule.title ?? null })) };
  }

  async decide(p: Principal, reqId: string, approve: boolean, body: any) {
    this.requireLibrary();
    const id = uuid(reqId, 'request id');
    const note = optStr(body?.note, 'note', 1000) ?? null;
    const smallSample = body?.small_sample === true;
    const out = await this.m.transaction(async (m) => {
      await bindTenant(m, p.tenantId);
      const [req] = await m.query(`SELECT * FROM detection_content_lifecycle_request WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, [p.tenantId, id]);
      if (!req) throw new NotFoundException(`request ${id} not found`);
      if (req.status !== 'pending') throw new ConflictException(`request ${id} is ${req.status}`);
      if (req.requested_by === actorOf(p) || req.requested_by === p.userId) {
        throw new ForbiddenException('separation of duties: the requester cannot decide their own activation request');
      }
      if (!approve) {
        await m.query(`UPDATE detection_content_lifecycle_request SET status = 'rejected', decided_by = $3, decided_at = now(), decision_note = $4 WHERE tenant_id = $1 AND id = $2`,
          [p.tenantId, id, actorOf(p), note]);
        await this.audit.append(m, { tenantId: p.tenantId, actor: actorOf(p), action: 'detection_content.activation_rejected', targetType: 'detection_rule', targetId: req.rule_id, payload: { request_id: id, note } });
        return { request_id: id, rule_id: req.rule_id, status: 'rejected' };
      }
      const [rule] = await m.query(`SELECT status FROM detection_rule WHERE tenant_id = $1 AND rule_key = $2 AND domain = $3 FOR UPDATE`, [p.tenantId, req.rule_id, DOMAIN]);
      if (!rule || rule.status !== 'shadow') throw new ConflictException(`rule ${req.rule_id} is no longer in shadow`);
      if (!this.lib.test(req.rule_id).passed) throw new ConflictException(`rule ${req.rule_id}: its test case fails; it cannot be activated`);
      const metrics = await this.shadowMetricsFor(m, p.tenantId, req.rule_id);
      if (metrics.fp_rate !== null && metrics.fp_rate > MAX_SHADOW_FP_RATE) {
        await m.query(`UPDATE detection_rule SET shadow_fpr = $3 WHERE tenant_id = $1 AND rule_key = $2`, [p.tenantId, req.rule_id, metrics.fp_rate]);
        throw new ConflictException(`rule ${req.rule_id}: shadow false-positive rate ${(metrics.fp_rate * 100).toFixed(1)}% is above ${MAX_SHADOW_FP_RATE * 100}%; tune it first`);
      }
      if (!metrics.sample_sufficient && !smallSample) {
        throw new ConflictException(`rule ${req.rule_id}: only ${metrics.dispositioned} dispositioned shadow hits (${MIN_SHADOW_SAMPLE} wanted); confirm small_sample to approve anyway`);
      }
      await m.query(`UPDATE detection_rule SET status = 'active', approved_by = $3, shadow_fpr = $4, updated_at = now() WHERE tenant_id = $1 AND rule_key = $2`,
        [p.tenantId, req.rule_id, actorOf(p), metrics.fp_rate]);
      await m.query(`UPDATE detection_content_lifecycle_request SET status = 'approved', decided_by = $3, decided_at = now(), decision_note = $4, small_sample = $5, metrics = $6::jsonb
                      WHERE tenant_id = $1 AND id = $2`, [p.tenantId, id, actorOf(p), note, !metrics.sample_sufficient, JSON.stringify(metrics)]);
      await this.audit.append(m, { tenantId: p.tenantId, actor: actorOf(p), action: 'detection_content.activation_approved', targetType: 'detection_rule', targetId: req.rule_id,
        payload: { request_id: id, requested_by: req.requested_by, note, small_sample: !metrics.sample_sufficient, metrics } });
      return { request_id: id, rule_id: req.rule_id, status: 'approved', lifecycle: 'active', small_sample: !metrics.sample_sufficient };
    });
    if (approve) this.markDirty(p.tenantId);
    return out;
  }

  // ── exceptions ─────────────────────────────────────────────────────────────

  async exceptions(p: Principal, q: any) {
    const state = oneOf(q?.state, 'state', ['active', 'all'] as const, 'active');
    const rule = q?.rule_id ? this.ruleOr404(q.rule_id).id : null;
    const rows = await this.m.query(
      `SELECT *, (revoked_at IS NULL AND expires_at > now()) AS active FROM detection_content_exception
        WHERE tenant_id = $1 AND ($2::text IS NULL OR rule_id = $2) AND ($3 = 'all' OR (revoked_at IS NULL AND expires_at > now()))
        ORDER BY created_at DESC LIMIT 1000`, [p.tenantId, rule, state]);
    return { items: rows };
  }

  async addException(p: Principal, body: any) {
    this.requireLibrary();
    const rule = this.ruleOr404(body?.rule_id).id;
    const field = oneOf(body?.field, 'field', Object.keys(FIELDS).filter((f) => FIELDS[f] === 'text'));
    const op = oneOf(body?.op, 'op', ['equals', 'contains', 'startswith', 'endswith'] as const);
    const value = reqStr(body?.value, 'value', 1, 256);
    const reason = reqStr(body?.reason, 'reason', 10, 1000);
    const days = intIn(body?.expires_in_days, 'expires_in_days', 1, 90, 30);
    const expires = new Date(Date.now() + days * 86400_000 - 60_000);
    validateException({ id: 'check', rule, field, op, value, expires_at: expires.toISOString() }, new Set([rule]));
    const [row] = await this.m.query(
      `INSERT INTO detection_content_exception (tenant_id, rule_id, field, op, value, reason, expires_at, created_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *`, [p.tenantId, rule, field, op, value, reason, expires, actorOf(p)]);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'detection_content.exception_added', targetType: 'detection_rule', targetId: rule,
      payload: { exception_id: row.id, field, op, value, reason, expires_at: expires.toISOString() } });
    this.markDirty(p.tenantId);
    return row;
  }

  async revokeException(p: Principal, id: string, body: any) {
    const eid = uuid(id, 'exception id');
    const reason = reqStr(body?.reason, 'reason', 10, 1000);
    const rows = rowsOf(await this.m.query(
      `UPDATE detection_content_exception SET revoked_by = $3, revoked_at = now(), revoke_reason = $4
        WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL RETURNING *`, [p.tenantId, eid, actorOf(p), reason]));
    if (!rows.length) throw new NotFoundException(`exception ${eid} not found or already revoked`);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'detection_content.exception_revoked', targetType: 'detection_rule', targetId: rows[0].rule_id,
      payload: { exception_id: eid, reason } });
    this.markDirty(p.tenantId);
    return rows[0];
  }

  // ── dispositions and the weekly false-positive review ─────────────────────

  async dispositionAlert(p: Principal, alertId: string, body: any) {
    const id = uuid(alertId, 'alert id');
    const disposition = oneOf(body?.disposition, 'disposition', ['true_positive', 'benign_positive', 'false_positive'] as const);
    const note = optStr(body?.note, 'note', 1000) ?? null;
    const [a] = await this.m.query(
      `SELECT id, source_rule_id, first_seen_at FROM alert WHERE tenant_id = $1 AND id = $2 AND alert_key LIKE 'AGENT:sdr:%'`, [p.tenantId, id]);
    if (!a) throw new NotFoundException(`alert ${id} is not an alert of a detection-library rule`);
    const [row] = await this.m.query(
      `INSERT INTO detection_content_disposition (tenant_id, alert_id, rule_id, lifecycle, occurred_at, disposition, note, decided_by)
       VALUES ($1, $2, $3, 'active', $4, $5, $6, $7)
       ON CONFLICT (tenant_id, alert_id) WHERE alert_id IS NOT NULL DO UPDATE SET disposition = EXCLUDED.disposition, note = EXCLUDED.note,
         decided_by = EXCLUDED.decided_by, decided_at = now() RETURNING *`,
      [p.tenantId, id, a.source_rule_id, a.first_seen_at, disposition, note, actorOf(p)]);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'detection_content.alert_dispositioned', targetType: 'alert', targetId: id,
      payload: { rule_id: a.source_rule_id, disposition, note } });
    return row;
  }

  async dispositionHit(p: Principal, hitId: string, body: any) {
    const id = uuid(hitId, 'hit id');
    const disposition = oneOf(body?.disposition, 'disposition', ['true_positive', 'benign_positive', 'false_positive'] as const);
    const note = optStr(body?.note, 'note', 1000) ?? null;
    const [h] = await this.m.query(`SELECT id, rule_id, lifecycle, occurred_at FROM detection_content_hit WHERE tenant_id = $1 AND id = $2`, [p.tenantId, id]);
    if (!h) throw new NotFoundException(`hit ${id} not found`);
    const [row] = await this.m.query(
      `INSERT INTO detection_content_disposition (tenant_id, hit_id, rule_id, lifecycle, occurred_at, disposition, note, decided_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
       ON CONFLICT (tenant_id, hit_id) WHERE hit_id IS NOT NULL DO UPDATE SET disposition = EXCLUDED.disposition, note = EXCLUDED.note,
         decided_by = EXCLUDED.decided_by, decided_at = now() RETURNING *`,
      [p.tenantId, id, h.rule_id, h.lifecycle, h.occurred_at, disposition, note, actorOf(p)]);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'detection_content.hit_dispositioned', targetType: 'detection_rule', targetId: h.rule_id,
      payload: { hit_id: id, disposition, note } });
    return row;
  }

  async fpReview(p: Principal, q: any) {
    const weeks = intIn(q?.weeks, 'weeks', 1, 12, 4);
    const rows: any[] = await this.m.query(
      `SELECT to_char(date_trunc('week', occurred_at), 'IYYY-"W"IW') AS week, date_trunc('week', occurred_at) AS week_start, rule_id,
              count(*)::int AS dispositioned, count(*) FILTER (WHERE disposition = 'false_positive')::int AS false_positives,
              count(*) FILTER (WHERE disposition = 'true_positive')::int AS true_positives,
              count(*) FILTER (WHERE disposition = 'benign_positive')::int AS benign_positives
         FROM detection_content_disposition
        WHERE tenant_id = $1 AND occurred_at >= date_trunc('week', now()) - make_interval(weeks => $2 - 1)
        GROUP BY 1, 2, 3 ORDER BY 2 DESC, 5 DESC`, [p.tenantId, weeks]);
    const alerts: any[] = await this.m.query(
      `SELECT to_char(date_trunc('week', occurred_at), 'IYYY-"W"IW') AS week, rule_id,
              count(DISTINCT detection_key) FILTER (WHERE outcome = 'raised')::int AS alerts,
              count(DISTINCT anchor_event_key) FILTER (WHERE outcome = 'shadow')::int AS shadow_hits
         FROM detection_content_hit WHERE tenant_id = $1 AND occurred_at >= date_trunc('week', now()) - make_interval(weeks => $2 - 1)
        GROUP BY 1, 2`, [p.tenantId, weeks]);
    const vol = new Map(alerts.map((a) => [`${a.week}|${a.rule_id}`, a]));
    const byWeek = new Map<string, any>();
    for (const r of rows) {
      const w = byWeek.get(r.week) ?? { week: r.week, week_start: r.week_start, dispositioned: 0, false_positives: 0, rules: [] as any[] };
      const rate = r.dispositioned ? r.false_positives / r.dispositioned : 0;
      const v = vol.get(`${r.week}|${r.rule_id}`);
      w.rules.push({ rule_id: r.rule_id, title: this.lib.rule(r.rule_id)?.compiled.rule.title ?? null, dispositioned: r.dispositioned,
        false_positives: r.false_positives, true_positives: r.true_positives, benign_positives: r.benign_positives,
        alerts: v?.alerts ?? 0, shadow_hits: v?.shadow_hits ?? 0, fp_rate: Math.round(rate * 10000) / 10000, over_target: rate > MAX_SHADOW_FP_RATE });
      w.dispositioned += r.dispositioned;
      w.false_positives += r.false_positives;
      byWeek.set(r.week, w);
    }
    const items = [...byWeek.values()].map((w) => ({ ...w, fp_rate: w.dispositioned ? Math.round((w.false_positives / w.dispositioned) * 10000) / 10000 : null,
      rules: w.rules.sort((a: any, b: any) => b.fp_rate - a.fp_rate || b.false_positives - a.false_positives) }));
    const total = items.reduce((a, w) => a + w.dispositioned, 0), fps = items.reduce((a, w) => a + w.false_positives, 0);
    return { weeks, target: MAX_SHADOW_FP_RATE, overall: { dispositioned: total, false_positives: fps, fp_rate: total ? Math.round((fps / total) * 10000) / 10000 : null,
      meets_target: total ? fps / total < MAX_SHADOW_FP_RATE : null }, items };
  }

  // ── coverage ───────────────────────────────────────────────────────────────

  async coverage(p: Principal) {
    this.requireLibrary();
    await this.ensureRules(this.m, p.tenantId);
    const states = await this.states(this.m, p.tenantId);
    const tech = new Map<string, any>();
    for (const lr of this.lib.rules()) {
      const r = lr.compiled.rule;
      const key = `${r.attack.tactic}|${r.attack.technique}`;
      const t = tech.get(key) ?? { tactic: r.attack.tactic, technique: r.attack.technique, name: r.attack.technique_name, rules: [] as any[] };
      t.rules.push({ id: r.id, title: r.title, lifecycle: states.get(r.id)?.status ?? 'draft', tested: this.lib.test(r.id).passed, platforms: r.platforms });
      tech.set(key, t);
    }
    const cells = [...tech.values()].map((t) => {
      const activeTested = t.rules.some((r: any) => r.lifecycle === 'active' && r.tested);
      const shadow = t.rules.some((r: any) => r.lifecycle === 'shadow');
      return { ...t, state: activeTested ? 'active_tested' : shadow ? 'shadow' : t.rules.some((r: any) => r.lifecycle === 'active') ? 'active_untested' : 'draft_only' };
    });
    const tactics = TACTICS.map((tactic) => {
      const cs = cells.filter((c) => c.tactic === tactic).sort((a, b) => a.technique.localeCompare(b.technique));
      return { tactic, techniques: cs, counts: { techniques: cs.length, active_tested: cs.filter((c) => c.state === 'active_tested').length,
        shadow: cs.filter((c) => c.state === 'shadow').length, rules: cs.reduce((a, c) => a + c.rules.length, 0) } };
    });
    return {
      library_version: this.lib.version, tactics,
      totals: { techniques: cells.length, active_tested: cells.filter((c) => c.state === 'active_tested').length, shadow: cells.filter((c) => c.state === 'shadow').length,
        draft_only: cells.filter((c) => c.state === 'draft_only').length, rules: this.lib.rules().length },
    };
  }

  // ── alerts ─────────────────────────────────────────────────────────────────

  async alerts(p: Principal, q: any) {
    const limit = intIn(q?.limit, 'limit', 1, 500, 100);
    const rule = q?.rule_id ? this.ruleOr404(q.rule_id).id : null;
    const rows = await this.m.query(
      `SELECT a.id, a.title, a.severity, a.status, a.device_id, a.source_rule_id AS rule_id, a.mitre_technique, a.mitre_tactic, a.confidence,
              a.first_seen_at, a.last_seen_at, a.metadata -> 'detection_content' AS detection_content,
              d.disposition, d.decided_by AS disposition_by, d.decided_at AS disposition_at, coalesce(e.hostname, ag.hostname) AS hostname
         FROM alert a
         LEFT JOIN detection_content_disposition d ON d.tenant_id = a.tenant_id AND d.alert_id = a.id
         LEFT JOIN endpoint e ON e.tenant_id = a.tenant_id AND e.device_id = a.device_id
         LEFT JOIN device_agent ag ON ag.tenant_id = a.tenant_id AND ag.device_id = a.device_id
        WHERE a.tenant_id = $1 AND a.alert_key LIKE 'AGENT:sdr:%' AND ($2::text IS NULL OR a.source_rule_id = $2)
        ORDER BY a.last_seen_at DESC LIMIT ${limit}`, [p.tenantId, rule]);
    return { items: rows.map((r: any) => ({ ...r, confidence: r.confidence === null ? null : Number(r.confidence) })) };
  }

  async hits(p: Principal, q: any) {
    const limit = intIn(q?.limit, 'limit', 1, 500, 100);
    const lifecycle = q?.lifecycle ? oneOf(q.lifecycle, 'lifecycle', ['shadow', 'active'] as const) : null;
    const rule = q?.rule_id ? this.ruleOr404(q.rule_id).id : null;
    const device = q?.device_id ? deviceId(q.device_id, 'device_id') : null;
    const rows = await this.m.query(
      `SELECT h.*, d.disposition FROM detection_content_hit h
         LEFT JOIN detection_content_disposition d ON d.tenant_id = h.tenant_id AND d.hit_id = h.id
        WHERE h.tenant_id = $1 AND ($2::text IS NULL OR h.lifecycle = $2) AND ($3::text IS NULL OR h.rule_id = $3) AND ($4::text IS NULL OR h.device_id = $4)
        ORDER BY h.occurred_at DESC LIMIT ${limit}`, [p.tenantId, lifecycle, rule, device]);
    return { items: rows };
  }

  // ── asset criticality (EDR-02.3) ───────────────────────────────────────────

  async devices(p: Principal, q: any) {
    const limit = intIn(q?.limit, 'limit', 1, 1000, 300);
    const text = optStr(q?.q, 'q', 100) ?? null;
    const rows = await this.m.query(
      `SELECT a.device_id, a.hostname, a.platform, a.status, a.last_heartbeat_at, coalesce(e.business_criticality, 'medium') AS criticality,
              e.business_criticality IS NOT NULL AS criticality_set,
              h.artifacts_held -> '${DETECTION_RULES_KIND}' ->> 'version' AS ruleset_version,
              (SELECT x->>'detail' FROM jsonb_array_elements(CASE WHEN jsonb_typeof(h.module_health) = 'array' THEN h.module_health ELSE '[]'::jsonb END) x
                WHERE x->>'module' = 'detect' LIMIT 1) AS detect_health,
              (SELECT x->>'state' FROM jsonb_array_elements(CASE WHEN jsonb_typeof(h.module_health) = 'array' THEN h.module_health ELSE '[]'::jsonb END) x
                WHERE x->>'module' = 'detect' LIMIT 1) AS detect_state
         FROM device_agent a
         LEFT JOIN endpoint e ON e.tenant_id = a.tenant_id AND e.device_id = a.device_id
         LEFT JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
        WHERE a.tenant_id = $1 AND a.status <> 'revoked' AND ($2::text IS NULL OR a.hostname ILIKE '%' || $2 || '%' OR a.device_id = $2)
        ORDER BY a.hostname LIMIT ${limit}`, [p.tenantId, text]);
    return { items: rows };
  }

  async setCriticality(p: Principal, dev: string, body: any) {
    const device = deviceId(dev);
    const criticality = oneOf(body?.criticality, 'criticality', ['high', 'medium', 'low'] as const);
    const reason = reqStr(body?.reason, 'reason', 5, 500);
    const [a] = await this.m.query(`SELECT device_id, hostname, platform, status, enrolled_at FROM device_agent WHERE tenant_id = $1 AND device_id = $2`, [p.tenantId, device]);
    const [e] = await this.m.query(`SELECT business_criticality FROM endpoint WHERE tenant_id = $1 AND device_id = $2`, [p.tenantId, device]);
    if (!a && !e) throw new NotFoundException(`device ${device} not found`);
    if (!e) {
      await this.m.query(
        `INSERT INTO endpoint (tenant_id, device_id, hostname, platform, enrollment_status, first_seen_at, last_seen_at, business_criticality)
         VALUES ($1, $2, $3, $4, CASE WHEN $5 = 'revoked' THEN 'revoked' ELSE 'enrolled' END, coalesce($6, now()), now(), $7)`,
        [p.tenantId, device, a.hostname, a.platform, a.status, a.enrolled_at, criticality]);
    } else {
      await this.m.query(`UPDATE endpoint SET business_criticality = $3 WHERE tenant_id = $1 AND device_id = $2`, [p.tenantId, device, criticality]);
    }
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'detection_content.criticality_set', targetType: 'endpoint', targetId: device,
      payload: { from: e?.business_criticality ?? null, to: criticality, reason } });
    return { device_id: device, criticality, previous: e?.business_criticality ?? null };
  }

  // ── rule sets ──────────────────────────────────────────────────────────────

  markDirty(tenantId: string) { if (!this.dirty.has(tenantId)) this.dirty.set(tenantId, Date.now()); }

  /** The rule-set document for a tenant (shadow and active rules, live exceptions). */
  async buildRuleSet(m: EntityManager, tenantId: string, version: string) {
    const states = await this.states(m, tenantId);
    const rules: any[] = [];
    let active = 0, shadow = 0;
    for (const lr of this.lib.rules()) {
      const st = states.get(lr.id)?.status;
      if (st !== 'shadow' && st !== 'active') continue;
      if (st === 'active') active++; else shadow++;
      rules.push({ ...lr.compiled.rule, lifecycle: st });
    }
    const ids = new Set(rules.map((r) => r.id));
    const exc: any[] = await m.query(
      `SELECT id, rule_id, field, op, value, expires_at FROM detection_content_exception
        WHERE tenant_id = $1 AND revoked_at IS NULL AND expires_at > now() ORDER BY created_at LIMIT 5000`, [tenantId]);
    const exceptions = exc.filter((x) => ids.has(x.rule_id)).map((x) => ({ id: x.id, rule: x.rule_id, field: x.field, op: x.op, value: x.value,
      expires_at: new Date(x.expires_at).toISOString().replace(/\.\d{3}Z$/, 'Z') }));
    const doc = { format: RULE_SET_FORMAT, version, issued_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'), library_version: this.lib.version!, rules, exceptions };
    // Content hash without the version and time, to skip unchanged publishes.
    const content = createHash('sha256').update(JSON.stringify({ l: doc.library_version, rules, exceptions })).digest('hex');
    return { doc, content, active, shadow, exceptions: exceptions.length };
  }

  async publishFor(m: EntityManager, tenantId: string, actor: string, trigger: 'manual' | 'auto', reason: string | null, force = false) {
    if (!this.lib.loaded) return { published: false, reason: `detection library not available: ${this.lib.loadError}` };
    if (!this.releases) return { published: false, reason: 'artefact releases are not available on this server (no artefact store configured)' };
    const [last] = await m.query(`SELECT version, content_sha256 FROM detection_content_ruleset WHERE tenant_id = $1 ORDER BY published_at DESC LIMIT 1`, [tenantId]);
    const version = nextRuleSetVersion(last?.version ?? null);
    const built = await this.buildRuleSet(m, tenantId, version);
    if (!force && last?.content_sha256 === built.content) return { published: false, reason: 'unchanged', version: last.version };
    const body = Buffer.from(JSON.stringify(built.doc));
    const row = await this.releases.publish(m, tenantId, actor, { kind: DETECTION_RULES_KIND, version, platform: 'any', arch: 'any', body: Readable.from([body]), declaredLength: body.length });
    await m.query(
      `INSERT INTO detection_content_ruleset (tenant_id, version, library_version, content_sha256, size, rules_active, rules_shadow, exceptions, release_sha256, trigger, reason, published_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
      [tenantId, version, built.doc.library_version, built.content, body.length, built.active, built.shadow, built.exceptions, row.sha256, trigger, reason, actor]);
    await this.audit.append(m, { tenantId, actor, action: 'detection_content.ruleset_published', targetType: 'detection_ruleset', targetId: version,
      payload: { trigger, reason, active: built.active, shadow: built.shadow, exceptions: built.exceptions, size: body.length, sha256: row.sha256 } });
    return { published: true, version, size: body.length, sha256: row.sha256, rules_active: built.active, rules_shadow: built.shadow, exceptions: built.exceptions };
  }

  async publish(p: Principal, body: any) {
    const reason = reqStr(body?.reason, 'reason', 5, 500);
    await this.ensureRules(this.m, p.tenantId);
    const r = await this.publishFor(this.m, p.tenantId, actorOf(p), 'manual', reason, body?.force === true);
    this.dirty.delete(p.tenantId);
    return r;
  }

  async rulesets(p: Principal) {
    const items = await this.m.query(`SELECT * FROM detection_content_ruleset WHERE tenant_id = $1 ORDER BY published_at DESC LIMIT 50`, [p.tenantId]);
    const latest = items[0] ?? null;
    const [held] = await this.m.query(
      `SELECT count(*)::int AS devices,
              count(*) FILTER (WHERE h.artifacts_held -> '${DETECTION_RULES_KIND}' ->> 'version' = $2)::int AS current
         FROM device_agent a LEFT JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
        WHERE a.tenant_id = $1 AND a.status = 'active'`, [p.tenantId, latest?.version ?? '']);
    return { latest, devices: held.devices, devices_current: held.current, pending_publish: this.dirty.has(p.tenantId), publishing_available: !!this.releases, items };
  }

  /** Debounced automatic publishing after lifecycle or exception changes. */
  @Interval(10_000)
  async publishDue() {
    if (this.publishing || this.stopped || !this.dirty.size) return;
    this.publishing = true;
    try {
      for (const [tenantId, since] of [...this.dirty.entries()]) {
        if (Date.now() - since < PUBLISH_DEBOUNCE_MS) continue;
        this.dirty.delete(tenantId);
        try {
          const r = await this.ds.transaction(async (m) => { await bindTenant(m, tenantId); return this.publishFor(m, tenantId, 'detection-content', 'auto', 'lifecycle or exception change'); });
          if ((r as any).published) this.logger.log(`rule set ${(r as any).version} published for tenant ${tenantId}`);
        } catch (err) {
          this.logger.error(`publishing the rule set for ${tenantId} failed: ${(err as Error).message}`);
          this.dirty.set(tenantId, Date.now());
        }
      }
    } finally { this.publishing = false; }
  }

  // ── simulations ────────────────────────────────────────────────────────────

  async addSimulation(p: Principal, body: any) {
    this.requireLibrary();
    const device = deviceId(body?.device_id, 'device_id');
    const platform = oneOf(body?.platform, 'platform', ['windows', 'linux', 'darwin'] as const);
    const label = reqStr(body?.label, 'label', 1, 200);
    const started = new Date(String(body?.started_at)), finished = new Date(String(body?.finished_at));
    if (Number.isNaN(started.getTime()) || Number.isNaN(finished.getTime()) || finished < started) bad('started_at and finished_at must be times, finished after started');
    if (!Array.isArray(body?.scenarios) || !body.scenarios.length || body.scenarios.length > 200) bad('scenarios must list 1-200 scenarios');
    const scenarios = body.scenarios.map((s: any, i: number) => {
      const id = reqStr(s?.id, `scenarios[${i}].id`, 1, 80);
      if (!/^[a-z0-9][a-z0-9._-]{0,79}$/.test(id)) bad(`scenarios[${i}].id must be lower-case letters, digits and ._-`);
      const technique = reqStr(s?.technique, `scenarios[${i}].technique`, 5, 9);
      if (!/^T\d{4}(\.\d{3})?$/.test(technique)) bad(`scenarios[${i}].technique must look like T1059.001`);
      if (!Array.isArray(s?.expected_rules) || !s.expected_rules.length || s.expected_rules.length > 10) bad(`scenarios[${i}].expected_rules must list 1-10 rules`);
      const expected = s.expected_rules.map((r: unknown) => this.ruleOr404(r).id);
      return { id, technique, name: optStr(s?.name, `scenarios[${i}].name`, 200) ?? id, expected_rules: expected,
        ran_at: s?.ran_at && !Number.isNaN(Date.parse(s.ran_at)) ? new Date(s.ran_at).toISOString() : null };
    });
    const [row] = await this.m.query(
      `INSERT INTO detection_content_simulation (tenant_id, device_id, platform, label, started_at, finished_at, scenarios, total, requested_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9) RETURNING *`,
      [p.tenantId, device, platform, label, started, finished, JSON.stringify(scenarios), scenarios.length, actorOf(p)]);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'detection_content.simulation_recorded', targetType: 'endpoint', targetId: device,
      payload: { simulation_id: row.id, label, scenarios: scenarios.length } });
    return this.evaluateSimulation(this.m, p.tenantId, row);
  }

  /** The server decides which expected rules fired, from its own hit records; a client cannot claim a detection. */
  async evaluateSimulation(m: EntityManager, tenantId: string, sim: any) {
    // Frozen once evaluated more than 10 minutes after the run ended.
    if (sim.evaluated_at && new Date(sim.evaluated_at).getTime() > new Date(sim.finished_at).getTime() + 10 * 60_000) return this.simView(sim);
    const hits: any[] = await m.query(
      `SELECT DISTINCT ON (rule_id, anchor_event_key) rule_id, lifecycle, outcome, occurred_at, recorded_at, latency_ms, alert_id, source
         FROM detection_content_hit WHERE tenant_id = $1 AND device_id = $2 AND occurred_at >= $3::timestamptz - interval '5 seconds'
          AND occurred_at <= $4::timestamptz + interval '5 seconds' ORDER BY rule_id, anchor_event_key, recorded_at`,
      [tenantId, sim.device_id, sim.started_at, sim.finished_at]);
    const alerts: any[] = await m.query(
      `SELECT id, first_seen_at, created_at FROM alert WHERE tenant_id = $1 AND id = ANY($2::uuid[])`, [tenantId, hits.map((h) => h.alert_id).filter(isUuid)]);
    const alertAt = new Map(alerts.map((a) => [a.id, a.created_at]));
    const results = (sim.scenarios as any[]).map((s) => {
      const rules = s.expected_rules.map((rid: string) => {
        const hs = hits.filter((h) => h.rule_id === rid && (!s.ran_at || new Date(h.occurred_at).getTime() >= new Date(s.ran_at).getTime() - 5000));
        const first = hs.sort((a, b) => new Date(a.recorded_at).getTime() - new Date(b.recorded_at).getTime())[0];
        const alerted = hs.find((h) => h.alert_id);
        const alertLatency = alerted && alertAt.has(alerted.alert_id) ? new Date(alertAt.get(alerted.alert_id)).getTime() - new Date(alerted.occurred_at).getTime() : null;
        return { rule_id: rid, detected: !!first, lifecycle: first?.lifecycle ?? null, outcome: first?.outcome ?? null, source: first?.source ?? null,
          latency_ms: first?.latency_ms ?? null, alert_id: alerted?.alert_id ?? null, alert_latency_ms: alertLatency };
      });
      return { id: s.id, name: s.name, technique: s.technique, detected: rules.every((r: any) => r.detected), rules };
    });
    const detected = results.filter((r) => r.detected).length;
    const [row] = rowsOf(await m.query(
      `UPDATE detection_content_simulation SET results = $3::jsonb, detected = $4, evaluated_at = now() WHERE tenant_id = $1 AND id = $2 RETURNING *`,
      [tenantId, sim.id, JSON.stringify(results), detected]));
    return this.simView(row ?? { ...sim, results, detected });
  }

  private simView(s: any) {
    const byTech = new Map<string, { technique: string; total: number; detected: number }>();
    for (const r of s.results ?? []) {
      const t = byTech.get(r.technique) ?? { technique: r.technique, total: 0, detected: 0 };
      t.total++; if (r.detected) t.detected++;
      byTech.set(r.technique, t);
    }
    return { ...s, detection_rate: s.total ? Math.round((s.detected / s.total) * 10000) / 10000 : null,
      by_technique: [...byTech.values()].map((t) => ({ ...t, rate: Math.round((t.detected / t.total) * 10000) / 10000 })).sort((a, b) => a.technique.localeCompare(b.technique)) };
  }

  async simulations(p: Principal, q: any) {
    const limit = intIn(q?.limit, 'limit', 1, 100, 20);
    const rows: any[] = await this.m.query(`SELECT * FROM detection_content_simulation WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT ${limit}`, [p.tenantId]);
    const items = [];
    for (const r of rows) items.push(await this.evaluateSimulation(this.m, p.tenantId, r));
    return { items };
  }

  async simulation(p: Principal, id: string) {
    const [r] = await this.m.query(`SELECT * FROM detection_content_simulation WHERE tenant_id = $1 AND id = $2`, [p.tenantId, uuid(id, 'simulation id')]);
    if (!r) throw new NotFoundException(`simulation ${id} not found`);
    return this.evaluateSimulation(this.m, p.tenantId, r);
  }

  // ── status ─────────────────────────────────────────────────────────────────

  async status(p: Principal, engine: { lastRun: any; backend: string }) {
    const cursors = await this.m.query(`SELECT pipeline, cursor_at, last_run_at, last_error, processed, hits FROM detection_content_cursor WHERE tenant_id = $1`, [p.tenantId]);
    const sets = await this.rulesets(p);
    const rules = this.lib.rules();
    return {
      library: { loaded: this.lib.loaded, version: this.lib.version, error: this.lib.loadError, rules: rules.length,
        windows: rules.filter((r) => r.compiled.rule.platforms.includes('windows')).length, linux: rules.filter((r) => r.compiled.rule.platforms.includes('linux')).length,
        tests_failing: rules.filter((r) => !this.lib.test(r.id).passed).map((r) => r.id) },
      engine: { backend: engine.backend, last_run: engine.lastRun, cursors },
      ruleset: { latest: sets.latest, devices: sets.devices, devices_current: sets.devices_current, pending_publish: sets.pending_publish, publishing_available: sets.publishing_available },
    };
  }
}

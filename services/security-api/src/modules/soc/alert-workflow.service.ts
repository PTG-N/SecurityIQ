import { Injectable, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { capabilitiesFor } from '../../common/auth/capabilities';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { AlertsService } from '../alerts/alerts.service';
import { SocPipelineService } from './pipeline.service';
import { bad, intIn, num, oneOf, optStr, percentiles, reqStr, rowsOf, SEV_RANK, uuid, uuidList } from './util';

/**
 * Alert workflow on top of the unified `alert` table: assignment, the alert
 * generation switch, grouping, insights, the SLA triage queue and the
 * vulnerability alert policy. docs/agent/scope/soc.md.
 */

/** Minutes to acknowledge, per severity. */
export const SLA_ACK_MINUTES: Record<string, number> = { critical: 15, high: 60, medium: 240, low: 1440, info: 4320 };
export const OPEN_STATUSES = ['new', 'acknowledged', 'investigating'];

export type SlaState = 'within' | 'at_risk' | 'breached' | 'met' | 'missed';

/** SLA state of one alert at `now`. Pure. */
export function slaFor(a: { severity: string; first_seen_at: Date | string; acknowledged_at?: Date | string | null }, now = new Date()) {
  const target = SLA_ACK_MINUTES[a.severity] ?? SLA_ACK_MINUTES.low;
  const start = new Date(a.first_seen_at).getTime();
  const due = new Date(start + target * 60_000);
  if (a.acknowledged_at) {
    const took = (new Date(a.acknowledged_at).getTime() - start) / 60_000;
    return { target_minutes: target, due_at: due.toISOString(), state: (took <= target ? 'met' : 'missed') as SlaState, used_pct: Math.round((took / target) * 100) };
  }
  const used = (now.getTime() - start) / 60_000 / target;
  const state: SlaState = used >= 1 ? 'breached' : used >= 0.75 ? 'at_risk' : 'within';
  return { target_minutes: target, due_at: due.toISOString(), state, used_pct: Math.round(used * 100) };
}

const actorOf = (p: Principal) => p.email ?? p.userId;

@Injectable()
export class AlertWorkflowService {
  constructor(
    private readonly ctx: TenantContext,
    private readonly audit: AuditService,
    private readonly alerts: AlertsService,
    private readonly pipeline: SocPipelineService,
  ) {}

  private get m(): EntityManager { return this.ctx.manager; }

  // ── Assignment ─────────────────────────────────────────────────────────────

  async assignees(p: Principal) {
    const users: any[] = await this.m.query(
      `SELECT email, display_name, roles FROM app_user WHERE tenant_id = $1 AND active ORDER BY display_name`, [p.tenantId]);
    const items = users.filter((u) => capabilitiesFor(u.roles ?? []).has('case:write'))
      .map((u) => ({ email: u.email, display_name: u.display_name, roles: u.roles }));
    const load: any[] = await this.m.query(
      `SELECT assigned_to, count(*)::int AS open FROM alert WHERE tenant_id = $1 AND status = ANY($2) AND assigned_to IS NOT NULL GROUP BY assigned_to`,
      [p.tenantId, OPEN_STATUSES]);
    const byUser = new Map(load.map((r) => [r.assigned_to, r.open]));
    return { items: items.map((u) => ({ ...u, open_alerts: byUser.get(u.email) ?? 0 })), capability: 'case:write' };
  }

  private async checkAssignee(p: Principal, assignee: unknown): Promise<string | null> {
    if (assignee === null) return null;
    const email = reqStr(assignee, 'assignee', 3, 320).toLowerCase();
    const ok = (await this.assignees(p)).items.some((u) => u.email.toLowerCase() === email);
    if (!ok) bad(`${email} is not an active user who can work alerts (case:write)`);
    return email;
  }

  async assign(p: Principal, id: string, body: any) {
    const alertId = uuid(id, 'id');
    if (body?.assignee === undefined) bad('assignee is required (an email, or null to unassign)');
    const assignee = await this.checkAssignee(p, body.assignee);
    const note = optStr(body?.note, 'note', 1000);
    const [row] = await this.m.query(`SELECT id, assigned_to FROM alert WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, [p.tenantId, alertId]);
    if (!row) throw new NotFoundException(`No alert ${alertId}`);
    await this.m.query(`UPDATE alert SET assigned_to = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2`, [p.tenantId, alertId, assignee]);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'alert.assigned', targetType: 'alert', targetId: alertId,
      payload: { from: row.assigned_to, to: assignee, note } });
    return this.alerts.get(alertId);
  }

  async bulkAssign(p: Principal, body: any) {
    const ids = uuidList(body?.ids, 'ids', 500);
    if (body?.assignee === undefined) bad('assignee is required (an email, or null to unassign)');
    const assignee = await this.checkAssignee(p, body.assignee);
    const rows: any[] = rowsOf(await this.m.query(
      `UPDATE alert SET assigned_to = $3, updated_at = now() WHERE tenant_id = $1 AND id = ANY($2::uuid[]) RETURNING id`, [p.tenantId, ids, assignee]));
    const found = new Set(rows.map((r) => r.id));
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'alert.bulk_assigned', targetType: 'alert', targetId: `${found.size} alerts`,
      payload: { to: assignee, ids: [...found] } });
    return { assigned: found.size, assignee, not_found: ids.filter((i) => !found.has(i)) };
  }

  // ── Generation switch ──────────────────────────────────────────────────────

  async generation(p: Principal) {
    const rows: any[] = await this.m.query(`SELECT * FROM soc_alert_generation WHERE tenant_id = $1 ORDER BY scope, scope_key`, [p.tenantId]);
    const all = rows.find((r) => r.scope === 'all');
    const [sup] = await this.m.query(
      `SELECT count(*)::int AS total, count(*) FILTER (WHERE last_seen_at > now() - interval '24 hours')::int AS last_24h, coalesce(sum(occurrences), 0)::int AS occurrences
         FROM soc_alert_suppressed WHERE tenant_id = $1`, [p.tenantId]);
    const [cur] = await this.m.query(`SELECT cursor_at, last_run_at, last_error, processed FROM soc_pipeline_cursor WHERE tenant_id = $1 AND pipeline = 'events'`, [p.tenantId]);
    return {
      enabled: all ? all.enabled : true,
      all: all ? { enabled: all.enabled, reason: all.reason, changed_by: all.changed_by, changed_at: all.changed_at } : { enabled: true, reason: null, changed_by: null, changed_at: null },
      rules: rows.filter((r) => r.scope === 'rule').map((r) => ({ rule_id: r.scope_key, enabled: r.enabled, reason: r.reason, changed_by: r.changed_by, changed_at: r.changed_at })),
      suppressed: { alerts: sup?.total ?? 0, last_24h: sup?.last_24h ?? 0, occurrences: sup?.occurrences ?? 0 },
      pipeline: { cursor_at: cur?.cursor_at ?? null, last_run_at: cur?.last_run_at ?? null, last_error: cur?.last_error ?? null, events_processed: num(cur?.processed),
        settle_seconds: 60, note: cur ? null : 'The pipeline has not run for this tenant yet.' },
    };
  }

  async setGeneration(p: Principal, enabled: boolean, body: any) {
    const scope = oneOf(body?.scope, 'scope', ['all', 'rule'] as const, 'all');
    const key = scope === 'rule' ? reqStr(body?.rule_id, 'rule_id', 1, 200) : '';
    const reason = reqStr(body?.reason, 'reason', 10, 500);
    await this.m.query(
      `INSERT INTO soc_alert_generation (tenant_id, scope, scope_key, enabled, reason, changed_by, changed_at) VALUES ($1, $2, $3, $4, $5, $6, now())
       ON CONFLICT (tenant_id, scope, scope_key) DO UPDATE SET enabled = EXCLUDED.enabled, reason = EXCLUDED.reason, changed_by = EXCLUDED.changed_by, changed_at = now()`,
      [p.tenantId, scope, key, enabled, reason, actorOf(p)]);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: enabled ? 'alert.generation_enabled' : 'alert.generation_disabled',
      targetType: 'alert_generation', targetId: scope === 'all' ? 'all' : `rule:${key}`, payload: { scope, rule_id: key || undefined, reason } });
    return this.generation(p);
  }

  async suppressed(p: Principal, q: any) {
    const limit = intIn(q?.limit, 'limit', 1, 500, 50);
    const offset = intIn(q?.offset, 'offset', 0, 1_000_000, 0);
    const rule = optStr(q?.rule_id, 'rule_id', 200);
    const params: unknown[] = [p.tenantId];
    let where = 'tenant_id = $1';
    if (rule) { params.push(rule); where += ` AND rule_id = $${params.length}`; }
    const items = await this.m.query(`SELECT * FROM soc_alert_suppressed WHERE ${where} ORDER BY last_seen_at DESC LIMIT ${limit} OFFSET ${offset}`, params);
    const [{ total }] = await this.m.query(`SELECT count(*)::int AS total FROM soc_alert_suppressed WHERE ${where}`, params);
    return { total, limit, offset, items };
  }

  // ── Grouping ───────────────────────────────────────────────────────────────

  private statusFilter(q: any): string[] {
    const s = oneOf(q?.status, 'status', ['open', 'all', 'new', 'acknowledged', 'investigating', 'resolved', 'closed'] as const, 'open');
    return s === 'open' ? OPEN_STATUSES : s === 'all' ? ['new', 'acknowledged', 'investigating', 'resolved', 'closed'] : [s];
  }

  async groups(p: Principal, q: any) {
    const statuses = this.statusFilter(q);
    const limit = intIn(q?.limit, 'limit', 1, 500, 100);
    const items = await this.m.query(
      `SELECT coalesce(source_rule_id, '(no rule)') AS rule_id, max(title) AS title, count(*)::int AS alerts,
              count(DISTINCT device_id)::int AS devices,
              count(*) FILTER (WHERE status = 'new')::int AS new,
              ${['critical', 'high', 'medium', 'low', 'info'].map((s) => `count(*) FILTER (WHERE severity = '${s}')::int AS "${s}"`).join(', ')},
              (array_agg(severity ORDER BY array_position(ARRAY['info','low','medium','high','critical'], severity) DESC))[1] AS max_severity,
              min(first_seen_at) AS first_seen_at, max(last_seen_at) AS last_seen_at,
              count(*) FILTER (WHERE assigned_to IS NULL)::int AS unassigned,
              array_agg(DISTINCT source) AS sources
         FROM alert WHERE tenant_id = $1 AND status = ANY($2)
        GROUP BY coalesce(source_rule_id, '(no rule)')
        ORDER BY max(array_position(ARRAY['info','low','medium','high','critical'], severity)) DESC, count(*) DESC LIMIT ${limit}`,
      [p.tenantId, statuses]);
    return { statuses, items, data_state: items.length ? 'LIVE' : 'NO DATA' };
  }

  async hosts(p: Principal, q: any) {
    const statuses = this.statusFilter(q);
    const limit = intIn(q?.limit, 'limit', 1, 500, 100);
    const items = await this.m.query(
      `SELECT a.device_id, max(coalesce(d.hostname, a.device_id)) AS hostname, count(*)::int AS alerts,
              count(DISTINCT a.source_rule_id)::int AS rules,
              count(*) FILTER (WHERE a.status = 'new')::int AS new,
              ${['critical', 'high', 'medium', 'low', 'info'].map((s) => `count(*) FILTER (WHERE a.severity = '${s}')::int AS "${s}"`).join(', ')},
              (array_agg(a.severity ORDER BY array_position(ARRAY['info','low','medium','high','critical'], a.severity) DESC))[1] AS max_severity,
              min(a.first_seen_at) AS first_seen_at, max(a.last_seen_at) AS last_seen_at
         FROM alert a LEFT JOIN device_agent d ON d.tenant_id = a.tenant_id AND d.device_id = a.device_id
        WHERE a.tenant_id = $1 AND a.status = ANY($2) AND a.device_id IS NOT NULL
        GROUP BY a.device_id
        ORDER BY max(array_position(ARRAY['info','low','medium','high','critical'], a.severity)) DESC, count(*) DESC LIMIT ${limit}`,
      [p.tenantId, statuses]);
    return { statuses, items, data_state: items.length ? 'LIVE' : 'NO DATA' };
  }

  async acknowledgeGroup(p: Principal, body: any) {
    const rule = reqStr(body?.rule_id, 'rule_id', 1, 200);
    const device = optStr(body?.device_id, 'device_id', 128);
    const note = optStr(body?.note, 'note', 1000);
    const params: unknown[] = [p.tenantId, rule === '(no rule)' ? null : rule, actorOf(p)];
    let where = `tenant_id = $1 AND status = 'new' AND source_rule_id IS NOT DISTINCT FROM $2`;
    if (device) { params.push(device); where += ` AND device_id = $${params.length}`; }
    const rows: any[] = rowsOf(await this.m.query(
      `UPDATE alert SET status = 'acknowledged', acknowledged_at = coalesce(acknowledged_at, now()), assigned_to = coalesce(assigned_to, $3), updated_at = now()
        WHERE ${where} RETURNING id`, params));
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'alert.group_acknowledged', targetType: 'alert_group',
      targetId: device ? `${rule}@${device}` : rule, payload: { rule_id: rule, device_id: device, note, ids: rows.map((r) => r.id) } });
    return { rule_id: rule, device_id: device ?? null, acknowledged: rows.length, ids: rows.map((r) => r.id) };
  }

  // ── Insights and triage ────────────────────────────────────────────────────

  async insights(p: Principal, q: any) {
    const days = intIn(q?.days, 'days', 1, 90, 14);
    const daily = await this.m.query(
      `WITH d AS (SELECT generate_series(date_trunc('day', now()) - ($2::int - 1) * interval '1 day', date_trunc('day', now()), interval '1 day') AS day)
       SELECT d.day,
              (SELECT count(*) FROM alert a WHERE a.tenant_id = $1 AND a.first_seen_at >= d.day AND a.first_seen_at < d.day + interval '1 day')::int AS raised,
              (SELECT count(*) FROM alert a WHERE a.tenant_id = $1 AND a.acknowledged_at >= d.day AND a.acknowledged_at < d.day + interval '1 day')::int AS acknowledged,
              (SELECT count(*) FROM alert a WHERE a.tenant_id = $1 AND coalesce(a.resolved_at, a.closed_at) >= d.day AND coalesce(a.resolved_at, a.closed_at) < d.day + interval '1 day')::int AS resolved,
              (SELECT count(*) FROM alert a WHERE a.tenant_id = $1 AND a.first_seen_at < d.day + interval '1 day'
                  AND (coalesce(a.resolved_at, a.closed_at) IS NULL OR coalesce(a.resolved_at, a.closed_at) >= d.day + interval '1 day'))::int AS open_at_end
         FROM d ORDER BY d.day`, [p.tenantId, days]);
    const acked: any[] = await this.m.query(
      `SELECT severity, EXTRACT(EPOCH FROM (acknowledged_at - first_seen_at)) / 60 AS minutes
         FROM alert WHERE tenant_id = $1 AND acknowledged_at IS NOT NULL AND acknowledged_at >= now() - ($2::int * interval '1 day')`, [p.tenantId, days]);
    const tta: Record<string, ReturnType<typeof percentiles>> = {};
    for (const s of ['critical', 'high', 'medium', 'low', 'info']) tta[s] = percentiles(acked.filter((a) => a.severity === s).map((a) => Math.max(0, Number(a.minutes))));
    const overall = percentiles(acked.map((a) => Math.max(0, Number(a.minutes))));
    const [open] = await this.m.query(
      `SELECT count(*)::int AS open, count(*) FILTER (WHERE assigned_to IS NULL)::int AS unassigned, min(first_seen_at) AS oldest
         FROM alert WHERE tenant_id = $1 AND status = ANY($2)`, [p.tenantId, OPEN_STATUSES]);
    const bySource = await this.m.query(
      `SELECT coalesce(source_rule_id, '(no rule)') AS rule_id, count(*)::int AS raised FROM alert
        WHERE tenant_id = $1 AND first_seen_at >= now() - ($2::int * interval '1 day') GROUP BY 1 ORDER BY 2 DESC LIMIT 10`, [p.tenantId, days]);
    return {
      days, daily, backlog: open,
      time_to_acknowledge_minutes: { overall, by_severity: tta },
      top_rules: bySource,
      sla_ack_minutes: SLA_ACK_MINUTES,
      data_state: daily.some((d: any) => d.raised > 0) ? 'LIVE' : 'NO DATA',
    };
  }

  async triage(p: Principal, q: any) {
    const limit = intIn(q?.limit, 'limit', 1, 500, 100);
    const assignee = optStr(q?.assignee, 'assignee', 320);
    const params: unknown[] = [p.tenantId, OPEN_STATUSES];
    let extra = '';
    if (assignee === 'me') { params.push(actorOf(p)); extra = ` AND assigned_to = $${params.length}`; }
    else if (assignee === 'unassigned') extra = ' AND assigned_to IS NULL';
    else if (assignee) { params.push(assignee); extra = ` AND assigned_to = $${params.length}`; }
    const rows: any[] = await this.m.query(
      `SELECT id, alert_key, title, severity, status, source, source_rule_id, device_id, assigned_to, first_seen_at, last_seen_at, acknowledged_at,
              mitre_technique, confidence
         FROM alert WHERE tenant_id = $1 AND status = ANY($2)${extra} LIMIT 5000`, params);
    const now = new Date();
    const items = rows.map((a) => ({ ...a, sla: slaFor(a, now) }))
      .sort((a, b) => {
        // Unacknowledged first, by due time; then acknowledged by severity.
        const ua = a.acknowledged_at ? 1 : 0; const ub = b.acknowledged_at ? 1 : 0;
        if (ua !== ub) return ua - ub;
        if (!ua) return a.sla.due_at.localeCompare(b.sla.due_at);
        return (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0);
      });
    const health = { within: 0, at_risk: 0, breached: 0, met: 0, missed: 0 } as Record<SlaState, number>;
    for (const i of items) health[i.sla.state as SlaState] += 1;
    const pending = health.within + health.at_risk + health.breached;
    return {
      sla_ack_minutes: SLA_ACK_MINUTES,
      health: { ...health, open: items.length, unacknowledged: pending, breach_rate: pending ? Math.round((health.breached / pending) * 1000) / 10 : 0,
        status: health.breached ? 'breached' : health.at_risk ? 'at_risk' : 'healthy' },
      items: items.slice(0, limit),
      data_state: items.length ? 'LIVE' : 'NO DATA',
    };
  }

  // ── Reconcile ──────────────────────────────────────────────────────────────

  /** Run the soc pipeline for the caller's tenant now, then the legacy reconcile. */
  async reconcile(p: Principal) {
    const pipeline = await this.pipeline.runTenant(p.tenantId);
    return { ...pipeline, note: 'Agent detection events, IOC matches, the vulnerability alert policy and posture-engine detections without an alert were processed. Events received in the last 60 s are picked up on the next run.' };
  }

  // ── Vulnerability alert policy ─────────────────────────────────────────────

  async vulnPolicy(p: Principal) {
    const [row] = await this.m.query(`SELECT * FROM soc_vuln_alert_policy WHERE tenant_id = $1`, [p.tenantId]);
    const policy = row ? { enabled: row.enabled, min_severity: row.min_severity, kev_always: row.kev_always,
      min_cvss: row.min_cvss === null ? null : Number(row.min_cvss), version: row.version, updated_by: row.updated_by, updated_at: row.updated_at }
      : { enabled: false, min_severity: 'critical', kev_always: true, min_cvss: null, version: 0, updated_by: null, updated_at: null };
    const [m] = await this.m.query(
      `SELECT count(*)::int AS open_findings,
              count(*) FILTER (WHERE ($2 AND kev) OR (severity = ANY($3) AND ($4::numeric IS NULL OR cvss_score >= $4::numeric)))::int AS matching
         FROM vuln_finding WHERE tenant_id = $1 AND state = 'open'`,
      [p.tenantId, policy.kev_always, Object.keys(SEV_RANK).filter((s) => s !== 'info' && SEV_RANK[s] >= SEV_RANK[policy.min_severity]), policy.min_cvss]);
    const [a] = await this.m.query(`SELECT count(*)::int AS n FROM alert WHERE tenant_id = $1 AND source_rule_id = 'SIQ.VULN.POLICY'`, [p.tenantId]);
    return { policy, findings: { open: m.open_findings, matching_policy: m.matching }, alerts_raised: a.n,
      note: policy.enabled ? 'Open agent CVE findings that meet the policy raise one alert per device and vulnerability.' : 'Vulnerability alerting is off.' };
  }

  async setVulnPolicy(p: Principal, body: any) {
    if (typeof body?.enabled !== 'boolean') bad('enabled must be true or false');
    const minSev = oneOf(body?.min_severity, 'min_severity', ['critical', 'high', 'medium', 'low'] as const, 'critical');
    const kev = body?.kev_always === undefined ? true : body.kev_always;
    if (typeof kev !== 'boolean') bad('kev_always must be true or false');
    let cvss: number | null = null;
    if (body?.min_cvss !== undefined && body.min_cvss !== null) {
      cvss = Number(body.min_cvss);
      if (!Number.isFinite(cvss) || cvss < 0 || cvss > 10) bad('min_cvss must be from 0 to 10, or null');
      cvss = Math.round(cvss * 10) / 10;
    }
    await this.m.query(
      `INSERT INTO soc_vuln_alert_policy (tenant_id, enabled, min_severity, kev_always, min_cvss, version, updated_by, updated_at)
       VALUES ($1, $2, $3, $4, $5, 1, $6, now())
       ON CONFLICT (tenant_id) DO UPDATE SET enabled = EXCLUDED.enabled, min_severity = EXCLUDED.min_severity, kev_always = EXCLUDED.kev_always,
         min_cvss = EXCLUDED.min_cvss, version = soc_vuln_alert_policy.version + 1, updated_by = EXCLUDED.updated_by, updated_at = now()`,
      [p.tenantId, body.enabled, minSev, kev, cvss, actorOf(p)]);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'alert.vulnerability_policy_set', targetType: 'vulnerability_alert_policy',
      targetId: p.tenantId, payload: { enabled: body.enabled, min_severity: minSev, kev_always: kev, min_cvss: cvss } });
    return this.vulnPolicy(p);
  }
}

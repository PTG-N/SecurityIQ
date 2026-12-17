import { ConflictException, Injectable, NotFoundException } from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { capabilitiesFor } from '../../common/auth/capabilities';
import { Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { bad, intIn, oneOf, optStr, percentiles, reqStr, rowsOf, SEV_RANK, tags as parseTags, uuidList } from './util';

/**
 * Incidents: a set of alerts worked as one case, with notes, tags, an
 * assignee, a status lifecycle and an append-only trail (`incident_event`).
 * docs/agent/scope/soc.md.
 */
export const INCIDENT_STATUSES = ['new', 'investigating', 'contained', 'resolved', 'closed'] as const;
export type IncidentStatus = (typeof INCIDENT_STATUSES)[number];
export const INCIDENT_TRANSITIONS: Record<IncidentStatus, IncidentStatus[]> = {
  new: ['investigating', 'contained', 'closed'],
  investigating: ['contained', 'resolved', 'closed'],
  contained: ['investigating', 'resolved'],
  resolved: ['investigating', 'closed'],
  closed: [],
};
const KEY_RE = /^INC-[0-9]{8}-[0-9A-F]{6}$/;
const actorOf = (p: Principal) => p.email ?? p.userId;

export function newIncidentKey(now = new Date()): string {
  return `INC-${now.toISOString().slice(0, 10).replace(/-/g, '')}-${randomBytes(3).toString('hex').toUpperCase()}`;
}

/** Minutes between two timestamps, or null. */
const mins = (a: unknown, b: unknown) => (a && b ? Math.max(0, (new Date(b as string).getTime() - new Date(a as string).getTime()) / 60_000) : null);

@Injectable()
export class IncidentsService {
  constructor(private readonly ctx: TenantContext, private readonly audit: AuditService) {}

  private get m(): EntityManager { return this.ctx.manager; }

  private async trail(p: Principal, incidentId: string, action: string, detail: Record<string, unknown>) {
    await this.m.query(`INSERT INTO incident_event (tenant_id, incident_id, actor, action, detail) VALUES ($1, $2, $3, $4, $5::jsonb)`,
      [p.tenantId, incidentId, actorOf(p), action, JSON.stringify(detail)]);
  }

  private async load(p: Principal, key: string, lock = false) {
    if (typeof key !== 'string' || !KEY_RE.test(key)) bad('incident key must look like INC-YYYYMMDD-XXXXXX');
    const [row] = await this.m.query(`SELECT * FROM incident WHERE tenant_id = $1 AND incident_key = $2${lock ? ' FOR UPDATE' : ''}`, [p.tenantId, key]);
    if (!row) throw new NotFoundException(`No incident ${key}`);
    return row;
  }

  private async alertsExist(p: Principal, ids: string[]) {
    const rows: any[] = await this.m.query(`SELECT id, severity, first_seen_at FROM alert WHERE tenant_id = $1 AND id = ANY($2::uuid[])`, [p.tenantId, ids]);
    const missing = ids.filter((i) => !rows.some((r) => r.id === i));
    if (missing.length) throw new NotFoundException(`No alert ${missing.slice(0, 5).join(', ')}`);
    return rows;
  }

  /** Recompute first_alert_at and escalate severity from the linked alerts. */
  private async refresh(p: Principal, incidentId: string) {
    await this.m.query(
      `UPDATE incident i SET
         first_alert_at = (SELECT min(a.first_seen_at) FROM incident_alert ia JOIN alert a ON a.id = ia.alert_id
                            WHERE ia.incident_id = i.id AND ia.removed_at IS NULL),
         updated_at = now()
       WHERE i.tenant_id = $1 AND i.id = $2`, [p.tenantId, incidentId]);
  }

  private async attach(p: Principal, inc: any, ids: string[]) {
    const rows = await this.alertsExist(p, ids);
    for (const id of ids) {
      await this.m.query(
        `INSERT INTO incident_alert (tenant_id, incident_id, alert_id, added_by) VALUES ($1, $2, $3, $4)
         ON CONFLICT (incident_id, alert_id) DO UPDATE SET removed_at = NULL, removed_by = NULL, added_by = EXCLUDED.added_by, added_at = now()`,
        [p.tenantId, inc.id, id, actorOf(p)]);
    }
    const top = rows.reduce((s, r) => (SEV_RANK[r.severity] > SEV_RANK[s] ? r.severity : s), inc.severity);
    if (top !== inc.severity) {
      await this.m.query(`UPDATE incident SET severity = $3 WHERE tenant_id = $1 AND id = $2`, [p.tenantId, inc.id, top]);
      await this.trail(p, inc.id, 'severity_escalated', { from: inc.severity, to: top });
    }
    await this.refresh(p, inc.id);
  }

  async list(p: Principal, q: any) {
    const limit = intIn(q?.limit, 'limit', 1, 200, 50);
    const offset = intIn(q?.offset, 'offset', 0, 1_000_000, 0);
    const params: unknown[] = [p.tenantId];
    const where = ['i.tenant_id = $1'];
    const status = optStr(q?.status, 'status', 20);
    if (status === 'open') where.push(`i.status IN ('new', 'investigating', 'contained')`);
    else if (status) { params.push(oneOf(status, 'status', INCIDENT_STATUSES)); where.push(`i.status = $${params.length}`); }
    const sev = optStr(q?.severity, 'severity', 20);
    if (sev) { params.push(oneOf(sev, 'severity', ['critical', 'high', 'medium', 'low', 'info'] as const)); where.push(`i.severity = $${params.length}`); }
    const assignee = optStr(q?.assignee, 'assignee', 320);
    if (assignee) { params.push(assignee === 'me' ? actorOf(p) : assignee); where.push(`i.assigned_to = $${params.length}`); }
    const tag = optStr(q?.tag, 'tag', 40);
    if (tag) { params.push(tag.toLowerCase()); where.push(`$${params.length} = ANY(i.tags)`); }
    const text = optStr(q?.q, 'q', 200);
    if (text) { params.push(`%${text.replace(/[%_\\]/g, (c) => `\\${c}`)}%`); where.push(`(i.title ILIKE $${params.length} OR i.incident_key ILIKE $${params.length})`); }
    const items = await this.m.query(
      `SELECT i.incident_key, i.title, i.severity, i.status, i.assigned_to, i.tags, i.created_by, i.created_at, i.updated_at, i.first_alert_at,
              (SELECT count(*) FROM incident_alert ia WHERE ia.incident_id = i.id AND ia.removed_at IS NULL)::int AS alerts,
              (SELECT count(DISTINCT a.device_id) FROM incident_alert ia JOIN alert a ON a.id = ia.alert_id WHERE ia.incident_id = i.id AND ia.removed_at IS NULL)::int AS devices
         FROM incident i WHERE ${where.join(' AND ')}
        ORDER BY CASE WHEN i.status IN ('resolved', 'closed') THEN 1 ELSE 0 END, array_position(ARRAY['info','low','medium','high','critical'], i.severity) DESC, i.created_at DESC
        LIMIT ${limit} OFFSET ${offset}`, params);
    const [{ total }] = await this.m.query(`SELECT count(*)::int AS total FROM incident i WHERE ${where.join(' AND ')}`, params);
    return { total, limit, offset, items };
  }

  async create(p: Principal, body: any) {
    const title = reqStr(body?.title, 'title', 3, 200);
    const description = optStr(body?.description, 'description', 4000) ?? null;
    const ids = uuidList(body?.alert_ids, 'alert_ids', 500);
    const alerts = await this.alertsExist(p, ids);
    const severity = body?.severity !== undefined ? oneOf(body.severity, 'severity', ['critical', 'high', 'medium', 'low', 'info'] as const)
      : alerts.reduce((s, r) => (SEV_RANK[r.severity] > SEV_RANK[s] ? r.severity : s), 'info');
    const tags = body?.tags === undefined ? [] : parseTags(body.tags);
    let row: any;
    for (let i = 0; i < 5 && !row; i++) {
      const rows = await this.m.query(
        `INSERT INTO incident (tenant_id, incident_key, title, description, severity, tags, created_by) VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (tenant_id, incident_key) DO NOTHING RETURNING *`,
        [p.tenantId, newIncidentKey(), title, description, severity, tags, actorOf(p)]);
      row = rows[0];
    }
    if (!row) throw new ConflictException('could not allocate an incident key');
    await this.trail(p, row.id, 'created', { title, severity, alert_ids: ids, tags });
    await this.attach(p, row, ids);
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'incident.created', targetType: 'incident', targetId: row.incident_key,
      payload: { alerts: ids.length, severity } });
    return this.detail(p, row.incident_key);
  }

  async detail(p: Principal, key: string) {
    const inc = await this.load(p, key);
    const alerts = await this.m.query(
      `SELECT a.id, a.alert_key, a.title, a.severity, a.status, a.source, a.source_rule_id, a.device_id, a.assigned_to, a.first_seen_at, a.last_seen_at,
              a.mitre_technique, ia.added_by, ia.added_at
         FROM incident_alert ia JOIN alert a ON a.id = ia.alert_id
        WHERE ia.tenant_id = $1 AND ia.incident_id = $2 AND ia.removed_at IS NULL ORDER BY a.first_seen_at`, [p.tenantId, inc.id]);
    const notes = await this.m.query(`SELECT id, author, body, created_at FROM incident_note WHERE tenant_id = $1 AND incident_id = $2 ORDER BY created_at`, [p.tenantId, inc.id]);
    const trail = await this.m.query(`SELECT id, actor, action, detail, at FROM incident_event WHERE tenant_id = $1 AND incident_id = $2 ORDER BY id`, [p.tenantId, inc.id]);
    const devices = [...new Set(alerts.map((a: any) => a.device_id).filter(Boolean))];
    const { id: _id, tenant_id: _t, ...rest } = inc;
    return {
      ...rest,
      allowed_transitions: INCIDENT_TRANSITIONS[inc.status as IncidentStatus] ?? [],
      alerts, devices, notes, trail,
      timings_minutes: {
        to_acknowledge: mins(inc.first_alert_at ?? inc.created_at, inc.acknowledged_at),
        to_contain: mins(inc.first_alert_at ?? inc.created_at, inc.contained_at),
        to_resolve: mins(inc.first_alert_at ?? inc.created_at, inc.resolved_at),
      },
    };
  }

  async addAlerts(p: Principal, key: string, body: any) {
    const inc = await this.load(p, key, true);
    if (inc.status === 'closed') bad('a closed incident cannot change');
    const ids = uuidList(body?.alert_ids, 'alert_ids', 500);
    await this.attach(p, inc, ids);
    await this.trail(p, inc.id, 'alerts_added', { alert_ids: ids });
    return this.detail(p, key);
  }

  async removeAlerts(p: Principal, key: string, body: any) {
    const inc = await this.load(p, key, true);
    if (inc.status === 'closed') bad('a closed incident cannot change');
    const ids = uuidList(body?.alert_ids, 'alert_ids', 500);
    const reason = optStr(body?.reason, 'reason', 500);
    const rows: any[] = rowsOf(await this.m.query(
      `UPDATE incident_alert SET removed_at = now(), removed_by = $4 WHERE tenant_id = $1 AND incident_id = $2 AND alert_id = ANY($3::uuid[]) AND removed_at IS NULL RETURNING alert_id`,
      [p.tenantId, inc.id, ids, actorOf(p)]));
    const [{ left }] = await this.m.query(`SELECT count(*)::int AS left FROM incident_alert WHERE incident_id = $1 AND removed_at IS NULL`, [inc.id]);
    if (left === 0) bad('an incident must keep at least one alert; close it instead');
    await this.refresh(p, inc.id);
    await this.trail(p, inc.id, 'alerts_removed', { alert_ids: rows.map((r) => r.alert_id), reason });
    return this.detail(p, key);
  }

  async assign(p: Principal, key: string, body: any) {
    const inc = await this.load(p, key, true);
    if (body?.assignee === undefined) bad('assignee is required (an email, or null to unassign)');
    let assignee: string | null = null;
    if (body.assignee !== null) {
      assignee = reqStr(body.assignee, 'assignee', 3, 320).toLowerCase();
      const users: any[] = await this.m.query(`SELECT roles FROM app_user WHERE tenant_id = $1 AND active AND lower(email) = $2`, [p.tenantId, assignee]);
      if (!users.some((u) => capabilitiesFor(u.roles ?? []).has('case:write'))) bad(`${assignee} is not an active user who can work incidents (case:write)`);
    }
    await this.m.query(`UPDATE incident SET assigned_to = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2`, [p.tenantId, inc.id, assignee]);
    await this.trail(p, inc.id, 'assigned', { from: inc.assigned_to, to: assignee });
    return this.detail(p, key);
  }

  async note(p: Principal, key: string, body: any) {
    const inc = await this.load(p, key);
    const text = reqStr(body?.body, 'body', 1, 8000);
    const [n] = await this.m.query(`INSERT INTO incident_note (tenant_id, incident_id, author, body) VALUES ($1, $2, $3, $4) RETURNING id`, [p.tenantId, inc.id, actorOf(p), text]);
    await this.trail(p, inc.id, 'note_added', { note_id: n.id, length: text.length });
    return this.detail(p, key);
  }

  async status(p: Principal, key: string, body: any) {
    const inc = await this.load(p, key, true);
    const next = oneOf(body?.status, 'status', INCIDENT_STATUSES);
    const allowed = INCIDENT_TRANSITIONS[inc.status as IncidentStatus] ?? [];
    if (!allowed.includes(next)) bad(`An incident in '${inc.status}' cannot move to '${next}'. Allowed: ${allowed.join(', ') || 'none'}.`);
    const resolution = optStr(body?.resolution, 'resolution', 2000);
    if ((next === 'resolved' || next === 'closed') && !resolution) bad('resolution is required to resolve or close an incident');
    const sets = ['status = $3', 'updated_at = now()'];
    if (next !== 'new') sets.push('acknowledged_at = coalesce(acknowledged_at, now())');
    if (next === 'contained' || next === 'resolved' || next === 'closed') sets.push('contained_at = coalesce(contained_at, now())');
    if (next === 'resolved' || next === 'closed') sets.push('resolved_at = coalesce(resolved_at, now())');
    if (next === 'closed') sets.push('closed_at = now()');
    if (next === 'investigating' && inc.status === 'resolved') sets.push('resolved_at = NULL');
    if (resolution) sets.push('resolution = $4');
    await this.m.query(`UPDATE incident SET ${sets.join(', ')} WHERE tenant_id = $1 AND id = $2`,
      resolution ? [p.tenantId, inc.id, next, resolution] : [p.tenantId, inc.id, next]);
    await this.trail(p, inc.id, 'status_changed', { from: inc.status, to: next, resolution });
    await this.audit.append(this.m, { tenantId: p.tenantId, actor: actorOf(p), action: 'incident.status_changed', targetType: 'incident', targetId: key,
      payload: { from: inc.status, to: next } });
    return this.detail(p, key);
  }

  async setTags(p: Principal, key: string, body: any) {
    const inc = await this.load(p, key, true);
    const next = parseTags(body?.tags);
    await this.m.query(`UPDATE incident SET tags = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2`, [p.tenantId, inc.id, next]);
    await this.trail(p, inc.id, 'tags_set', { from: inc.tags, to: next });
    return this.detail(p, key);
  }

  /** MTTA, MTTC, MTTR (minutes) from first alert, over incidents created in the window. */
  async metrics(p: Principal, q: any) {
    const days = intIn(q?.days, 'days', 1, 365, 30);
    const rows: any[] = await this.m.query(
      `SELECT severity, status, created_at, coalesce(first_alert_at, created_at) AS start_at, acknowledged_at, contained_at, resolved_at
         FROM incident WHERE tenant_id = $1 AND created_at >= now() - ($2::int * interval '1 day')`, [p.tenantId, days]);
    const pick = (list: any[], col: string) => percentiles(list.map((r) => mins(r.start_at, r[col])).filter((x): x is number => x !== null));
    const block = (list: any[]) => {
      const a = pick(list, 'acknowledged_at'); const c = pick(list, 'contained_at'); const r = pick(list, 'resolved_at');
      const mean = (col: string) => {
        const v = list.map((x) => mins(x.start_at, x[col])).filter((x): x is number => x !== null);
        return v.length ? Math.round((v.reduce((s, x) => s + x, 0) / v.length) * 10) / 10 : null;
      };
      return { incidents: list.length, mtta_minutes: mean('acknowledged_at'), mttc_minutes: mean('contained_at'), mttr_minutes: mean('resolved_at'),
        tta: a, ttc: c, ttr: r };
    };
    const bySeverity: Record<string, unknown> = {};
    for (const s of ['critical', 'high', 'medium', 'low', 'info']) bySeverity[s] = block(rows.filter((r) => r.severity === s));
    const byStatus: Record<string, number> = {};
    for (const s of INCIDENT_STATUSES) byStatus[s] = rows.filter((r) => r.status === s).length;
    return { days, ...block(rows), by_severity: bySeverity, by_status: byStatus,
      definitions: 'MTTA: first alert to acknowledged (left new). MTTC: first alert to contained. MTTR: first alert to resolved. Means over incidents created in the window that reached that point.',
      data_state: rows.length ? 'LIVE' : 'NO DATA' };
  }
}

import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { Principal } from '../../common/auth/principal';
import { AgentCommandService } from '../agent-control/agent-command.service';
import { AgentPolicyService } from '../agent-control/agent-policy.service';
import { ResponseService } from '../response/response.service';
import { LATEST_ASSESSMENT_SQL, agentView, byDevice, clampLimit, fleet, iso, jsonOf, returned } from './itops-sql';
import { MAX_ROLLOUT_DEVICES, MAX_WAVES, releaseDecision, splitWaves, tally } from './rollout';
import { WindowRow, windowOpen } from './windows';

const PATCH_ID_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const CLASSES = ['security', 'critical', 'definition', 'rollup', 'update', 'feature', 'driver', 'upgrade', 'tool', 'other'];
const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
/** At most this many patch ids in one INSTALL_PATCHES (the agent's limit is higher; keep plans reviewable). */
const MAX_IDS_PER_ACTION = 50;
const MAX_DEPLOY_DEVICES = 500;
const OPEN_COMMAND = ['queued', 'delivered', 'accepted'];

export interface PatchUpdate { id: string; title?: string; name?: string; classification?: string; severity?: string; eligible?: boolean;
  advisories?: string[]; reboot_required?: boolean; ambiguous?: boolean; size_bytes?: number }

/**
 * Endpoint posture and patch management (decision 15) on the agent's own
 * data: rule results and posture snapshots, patch_status assessments,
 * INSTALL_PATCHES commands. Installing goes only through INSTALL_PATCHES
 * response actions: one person proposes, another approves, the eight gates
 * pass, the dispatcher signs the command. This service proposes; it never
 * approves or executes.
 */
@Injectable()
export class PatchService {
  constructor(
    private readonly audit: AuditService,
    private readonly response: ResponseService,
    private readonly commands: AgentCommandService,
    private readonly policies: AgentPolicyService,
  ) {}

  // ── Posture ─────────────────────────────────────────────────────────────

  private static score(pass: number, fail: number): number | null {
    return pass + fail > 0 ? Math.round((pass / (pass + fail)) * 100) : null;
  }

  /** Latest result of every rule per device. */
  private async latestRules(m: EntityManager, t: string, deviceId: string | null) {
    return (await m.query(`
      SELECT DISTINCT ON (device_id, rule_id) device_id, rule_id, name, severity, domain, state, reason, actionable, evaluated_at
        FROM rule_result WHERE tenant_id = $1 AND ($2::text IS NULL OR device_id = $2)
       ORDER BY device_id, rule_id, evaluated_at DESC`, [t, deviceId])) ?? [];
  }

  async dashboard(m: EntityManager, t: string) {
    const [rows, rules, assessments] = await Promise.all([fleet(m, t), this.latestRules(m, t, null), byDevice<any>(m, LATEST_ASSESSMENT_SQL, t)]);
    const per = new Map<string, { pass: number; fail: number; critical: number }>();
    const failing = new Map<string, { ruleId: string; name: string; severity: string; devices: number }>();
    for (const r of rules) {
      const d = per.get(r.device_id) ?? { pass: 0, fail: 0, critical: 0 };
      if (r.state === 'pass') d.pass++;
      if (r.state === 'fail') {
        d.fail++;
        if (r.severity === 'critical') d.critical++;
        const f = failing.get(r.rule_id) ?? { ruleId: r.rule_id, name: r.name, severity: r.severity, devices: 0 };
        f.devices++;
        failing.set(r.rule_id, f);
      }
      per.set(r.device_id, d);
    }
    const scores = [...per.values()].map((d) => PatchService.score(d.pass, d.fail)).filter((s): s is number => s !== null);
    const bands = { good: 0, fair: 0, poor: 0 };
    for (const s of scores) bands[s >= 90 ? 'good' : s >= 70 ? 'fair' : 'poor']++;
    let missing = 0; let critical = 0; let reboot = 0;
    for (const a of assessments.values()) {
      const raw = jsonOf<any>(a.raw_event) ?? {};
      missing += Number(raw.missing_total) || 0;
      critical += (Number(raw.by_severity?.critical) || 0) + (Number(raw.by_severity?.high) || 0);
      if (raw.reboot_pending) reboot++;
    }
    const agents = rows.filter((f) => f.has_agent);
    return {
      devices: rows.length, withAgent: agents.length, online: agents.filter((f) => f.online).length,
      postureReporting: per.size,
      averageScore: scores.length ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) : null,
      bands, topFailingRules: [...failing.values()].sort((a, b) => b.devices - a.devices).slice(0, 10),
      patches: { devicesAssessed: assessments.size, missing, criticalOrHigh: critical, rebootPending: reboot },
      devicesList: rows.filter((f) => f.has_agent).map((f) => {
        const d = per.get(f.device_id);
        const a = jsonOf<any>(assessments.get(f.device_id)?.raw_event);
        return { deviceId: f.device_id, hostname: f.hostname, platform: f.platform, agentStatus: f.agent_status,
          score: d ? PatchService.score(d.pass, d.fail) : null, failing: d?.fail ?? 0, criticalFailing: d?.critical ?? 0,
          missingPatches: a ? Number(a.missing_total) || 0 : null };
      }),
    };
  }

  async snapshot(m: EntityManager, t: string, deviceId: string) {
    const [f] = await fleet(m, t, deviceId);
    if (!f) throw new NotFoundException(`No device '${deviceId}' in this tenant.`);
    const [rules, assessments] = await Promise.all([this.latestRules(m, t, deviceId), byDevice<any>(m, LATEST_ASSESSMENT_SQL, t, deviceId)]);
    const pass = rules.filter((r: any) => r.state === 'pass').length;
    const fail = rules.filter((r: any) => r.state === 'fail').length;
    const a = jsonOf<any>(assessments.get(deviceId)?.raw_event);
    return {
      deviceId, hostname: f.hostname, platform: f.platform, agent: agentView(f),
      score: PatchService.score(pass, fail), rules: { pass, fail, total: rules.length },
      failing: rules.filter((r: any) => r.state === 'fail').map((r: any) => ({ ruleId: r.rule_id, name: r.name, severity: r.severity, domain: r.domain, reason: r.reason, evaluatedAt: iso(r.evaluated_at) })),
      patches: a ? { assessedAt: a.assessed_at ?? null, provider: a.provider ?? null, missing: Number(a.missing_total) || 0,
        eligible: Number(a.eligible_total) || 0, bySeverity: a.by_severity ?? {}, rebootPending: !!a.reboot_pending } : null,
      identityConfidence: f.identity_confidence !== null && f.identity_confidence !== undefined ? Number(f.identity_confidence) : null,
    };
  }

  async history(m: EntityManager, t: string, deviceId: string, q: Record<string, unknown>) {
    const rows = await m.query(`
      SELECT date_trunc('minute', evaluated_at) AS at,
             count(*) FILTER (WHERE state = 'pass')::int AS pass, count(*) FILTER (WHERE state = 'fail')::int AS fail,
             count(*)::int AS total
        FROM rule_result WHERE tenant_id = $1 AND device_id = $2 AND evaluated_at >= now() - make_interval(days => $3::int)
       GROUP BY 1 ORDER BY 1 DESC LIMIT 500`, [t, deviceId, clampLimit(q.days, 30, 365)]);
    return { deviceId, items: (rows ?? []).map((r: any) => ({ at: iso(r.at), pass: r.pass, fail: r.fail, total: r.total, score: PatchService.score(r.pass, r.fail) })).reverse() };
  }

  async fleetCoverage(m: EntityManager, t: string) {
    const rows = await fleet(m, t);
    const agents = rows.filter((f) => f.has_agent && f.agent_record_status !== 'revoked');
    const within = (mins: number) => agents.filter((f) => f.heartbeat_at && Date.now() - new Date(f.heartbeat_at).getTime() <= mins * 60_000).length;
    const [scan] = (await m.query(`
      SELECT count(DISTINCT coalesce(h.device_id, h.address))::int AS seen,
             count(DISTINCT h.address) FILTER (WHERE h.device_id IS NULL OR NOT EXISTS (
               SELECT 1 FROM device_agent a WHERE a.tenant_id = h.tenant_id AND a.device_id = h.device_id))::int AS without_agent
        FROM network_scan_host h WHERE h.tenant_id = $1 AND h.observed_at >= now() - interval '30 days'`, [t])) ?? [{ seen: 0, without_agent: 0 }];
    const byPlatform: Record<string, { enrolled: number; checkedIn24h: number }> = {};
    for (const f of agents) {
      const p = byPlatform[f.platform ?? 'unknown'] ??= { enrolled: 0, checkedIn24h: 0 };
      p.enrolled++;
      if (f.heartbeat_at && Date.now() - new Date(f.heartbeat_at).getTime() <= 86_400_000) p.checkedIn24h++;
    }
    const estate = rows.length + Number(scan.without_agent ?? 0);
    return {
      estate, inventoryDevices: rows.length, enrolled: agents.length,
      revoked: rows.filter((f) => f.agent_record_status === 'revoked').length,
      notEnrolled: rows.filter((f) => !f.has_agent).length, seenByScannerWithoutAgent: Number(scan.without_agent ?? 0),
      checkedIn: { last15m: within(15), last24h: within(24 * 60), last7d: within(7 * 24 * 60) },
      neverCheckedIn: agents.filter((f) => !f.heartbeat_at).length,
      coveragePct: estate ? Math.round((agents.length / estate) * 100) : null,
      byPlatform,
    };
  }

  /** "Scan for pending updates": ASSESS_PATCHES (read-only, no approval) to the patch module. */
  async scan(m: EntityManager, t: string, actor: string, deviceId: string) {
    const [f] = await fleet(m, t, deviceId);
    if (!f || !f.has_agent) throw new NotFoundException(`No enrolled SecurityIQ agent for '${deviceId}'.`);
    const c = await this.commands.issueOperatorCommand(m, { tenantId: t, deviceId, type: 'ASSESS_PATCHES', params: {}, actor });
    return { deviceId, commandId: c.id, type: c.type, status: c.status, expiresAt: iso(c.expiresAt),
      note: 'The patch module answers accepted and reports the assessment as patch_status (reason on_demand); the command completes with the counts.' };
  }

  // ── Catalogue ───────────────────────────────────────────────────────────

  private async assessments(m: EntityManager, t: string, deviceId: string | null = null) {
    return byDevice<any>(m, LATEST_ASSESSMENT_SQL, t, deviceId);
  }

  private static updates(raw: any): PatchUpdate[] {
    return Array.isArray(raw?.updates) ? raw.updates.filter((u: any) => u && typeof u.id === 'string') : [];
  }

  async patches(m: EntityManager, t: string, q: Record<string, unknown>) {
    const [assess, catalogue, rows] = await Promise.all([
      this.assessments(m, t),
      m.query(`SELECT * FROM itops_patch_catalogue WHERE tenant_id = $1`, [t]),
      fleet(m, t),
    ]);
    const platform = new Map(rows.map((f) => [f.device_id, f.platform]));
    const map = new Map<string, any>();
    for (const [deviceId, a] of assess) {
      for (const u of PatchService.updates(jsonOf(a.raw_event))) {
        const e = map.get(u.id) ?? { id: u.id, title: u.title || u.name || u.id, classification: u.classification ?? 'other',
          severity: u.severity ?? 'low', advisories: u.advisories ?? [], rebootRequired: !!u.reboot_required, platforms: new Set<string>(),
          missingOn: 0, eligibleOn: 0, source: 'assessment', requiredBaseline: false };
        e.missingOn++;
        if (u.eligible) e.eligibleOn++;
        if (platform.get(deviceId)) e.platforms.add(platform.get(deviceId));
        if ((SEV_RANK[u.severity ?? ''] ?? 0) > (SEV_RANK[e.severity] ?? 0)) e.severity = u.severity;
        map.set(u.id, e);
      }
    }
    for (const c of catalogue ?? []) {
      const e = map.get(c.patch_id) ?? { id: c.patch_id, title: c.title || c.patch_id, classification: c.classification, severity: c.severity,
        advisories: [], rebootRequired: false, platforms: new Set<string>(), missingOn: 0, eligibleOn: 0 };
      e.source = map.has(c.patch_id) && c.source === 'assessment' ? 'assessment' : c.source;
      e.catalogued = true;
      e.requiredBaseline = !!c.required_baseline;
      if (c.platform) e.platforms.add(c.platform);
      map.set(c.patch_id, e);
    }
    let items = [...map.values()].map((e) => ({ ...e, platforms: [...e.platforms] }));
    if (q.required === 'true') items = items.filter((i) => i.requiredBaseline);
    if (typeof q.severity === 'string') items = items.filter((i) => i.severity === q.severity);
    items.sort((a, b) => Number(b.requiredBaseline) - Number(a.requiredBaseline) || (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0) || b.missingOn - a.missingOn);
    return { devicesAssessed: assess.size, items: items.slice(0, clampLimit(q.limit, 1000, 5000)),
      source: 'patch_status assessments from the SecurityIQ agent, plus patches added to the catalogue by hand' };
  }

  async addPatch(m: EntityManager, t: string, actor: string, body: Record<string, unknown>) {
    const id = String(body.id ?? '');
    if (!PATCH_ID_RE.test(id)) throw new BadRequestException('id must be a patch catalogue id (lower case, [a-z0-9._-], e.g. kb5032190, apt-openssl-3.0.2-0ubuntu1.15).');
    const classification = String(body.classification ?? 'other');
    const severity = String(body.severity ?? 'low');
    if (!CLASSES.includes(classification)) throw new BadRequestException(`classification must be one of ${CLASSES.join(', ')}.`);
    if (!SEVERITIES.includes(severity)) throw new BadRequestException(`severity must be one of ${SEVERITIES.join(', ')}.`);
    const platform = body.platform === undefined || body.platform === null || body.platform === '' ? null : String(body.platform);
    if (platform && !['windows', 'linux', 'darwin'].includes(platform)) throw new BadRequestException('platform must be windows, linux or darwin.');
    const title = typeof body.title === 'string' ? body.title.slice(0, 300) : '';
    const [row] = (await m.query(`INSERT INTO itops_patch_catalogue (tenant_id, patch_id, title, classification, severity, platform, source, created_by)
      VALUES ($1, $2, $3, $4, $5, $6, 'manual', $7) ON CONFLICT (tenant_id, patch_id) DO NOTHING RETURNING *`,
    [t, id, title, classification, severity, platform, actor])) ?? [];
    if (!row) throw new BadRequestException(`Patch '${id}' is already in the catalogue.`);
    await this.audit.append(m, { tenantId: t, actor, action: 'itops.patch_catalogued', targetType: 'patch', targetId: id, payload: { classification, severity, platform } });
    return row;
  }

  async requiredBaseline(m: EntityManager, t: string, actor: string, id: string, body: Record<string, unknown>) {
    if (!PATCH_ID_RE.test(id)) throw new BadRequestException('id must be a patch catalogue id.');
    const required = body.required !== false;
    let [row] = returned(await m.query(`UPDATE itops_patch_catalogue SET required_baseline = $3, required_set_by = $4, required_set_at = now()
      WHERE tenant_id = $1 AND patch_id = $2 RETURNING *`, [t, id, required, actor])) ?? [];
    if (!row) {
      // A patch the agents report: record it with what the assessments say.
      const known = (await this.patches(m, t, { limit: 5000 })).items.find((i: any) => i.id === id);
      if (!known) throw new NotFoundException(`Patch '${id}' is neither in the catalogue nor reported missing by any agent.`);
      [row] = await m.query(`INSERT INTO itops_patch_catalogue (tenant_id, patch_id, title, classification, severity, source, required_baseline,
        required_set_by, required_set_at, created_by) VALUES ($1, $2, $3, $4, $5, 'assessment', $6, $7, now(), $7) RETURNING *`,
      [t, id, String(known.title).slice(0, 300), CLASSES.includes(known.classification) ? known.classification : 'other',
        SEVERITIES.includes(known.severity) ? known.severity : 'low', required, actor]);
    }
    await this.audit.append(m, { tenantId: t, actor, action: 'itops.patch_required_baseline', targetType: 'patch', targetId: id, payload: { required } });
    return row;
  }

  async devicePatches(m: EntityManager, t: string, deviceId: string) {
    const [f] = await fleet(m, t, deviceId);
    if (!f) throw new NotFoundException(`No device '${deviceId}' in this tenant.`);
    const a = (await this.assessments(m, t, deviceId)).get(deviceId);
    const raw = jsonOf<any>(a?.raw_event);
    const installs = await m.query(`SELECT id, status, params, result, issued_at, finished_at, response_action_id FROM agent_command
      WHERE tenant_id = $1 AND device_id = $2 AND type IN ('INSTALL_PATCHES', 'ASSESS_PATCHES') ORDER BY issued_at DESC LIMIT 50`, [t, deviceId]);
    return {
      deviceId, hostname: f.hostname, platform: f.platform,
      assessment: raw ? { assessedAt: raw.assessed_at ?? iso(a.occurred_at), reason: raw.reason ?? null, provider: raw.provider ?? null,
        missing: Number(raw.missing_total) || 0, eligible: Number(raw.eligible_total) || 0, rebootPending: !!raw.reboot_pending,
        truncated: !!raw.truncated, updates: PatchService.updates(raw) } : null,
      reason: raw ? null : 'The patch module has not reported an assessment for this device yet; POST .../scan asks for one now.',
      commands: (installs ?? []).map((c: any) => ({ ...c, issued_at: iso(c.issued_at), finished_at: iso(c.finished_at) })),
    };
  }

  async recommendations(m: EntityManager, t: string, deviceId: string) {
    const d = await this.devicePatches(m, t, deviceId);
    const required = new Set<string>(((await m.query(`SELECT patch_id FROM itops_patch_catalogue WHERE tenant_id = $1 AND required_baseline`, [t])) ?? []).map((r: any) => r.patch_id));
    const updates = (d.assessment?.updates ?? []).filter((u) => !u.ambiguous);
    const items = updates.map((u) => {
      const why: string[] = [];
      if (required.has(u.id)) why.push('required baseline');
      if (u.severity === 'critical' || u.severity === 'high') why.push(`${u.severity} severity`);
      if (u.classification === 'security' || u.classification === 'critical') why.push(`${u.classification} update`);
      if (u.eligible) why.push('eligible under the device patch policy');
      const advisories = (u.advisories ?? []).filter((x) => /^CVE-/.test(x));
      if (advisories.length) why.push(`fixes ${advisories.length} CVE(s)`);
      const rank = (required.has(u.id) ? 100 : 0) + (SEV_RANK[u.severity ?? ''] ?? 0) * 10 + (u.eligible ? 5 : 0) + Math.min(advisories.length, 4);
      return { ...u, requiredBaseline: required.has(u.id), rank, why };
    }).sort((a, b) => b.rank - a.rank);
    const missingRequired = [...required].filter((id) => updates.some((u) => u.id === id));
    return { deviceId, assessedAt: d.assessment?.assessedAt ?? null, items, missingRequired,
      recommend: items.filter((i) => i.rank >= 30).map((i) => i.id).slice(0, MAX_IDS_PER_ACTION),
      reason: d.reason };
  }

  // ── Deployment ──────────────────────────────────────────────────────────

  /** Windows the agents of a device group enforce: the targeted policy's `patch` section. */
  private async enforcedWindows(m: EntityManager, t: string, group: string | null, cache: Map<string, WindowRow[] | null>) {
    const key = group ?? '';
    if (cache.has(key)) return cache.get(key)!;
    const p = await this.policies.targetFor(m, t, group);
    let out: WindowRow[] | null = null;
    const text = p?.sections?.patch;
    if (text) {
      const s = jsonOf<any>(text);
      const tz = typeof s?.timezone === 'string' && s.timezone !== 'local' ? s.timezone : 'UTC';
      if (Array.isArray(s?.maintenance_windows)) {
        out = s.maintenance_windows.filter((w: any) => w && Array.isArray(w.days)).map((w: any) => ({
          days: w.days.includes('*') ? ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'] : w.days.map((d: string) => d.slice(0, 3).toLowerCase()),
          start_time: String(w.start), end_time: String(w.end), timezone: tz,
        }));
      }
    }
    cache.set(key, out);
    return out;
  }

  /** Dry run: who would get these patches and what would stop each install. Writes nothing. */
  async plan(m: EntityManager, t: string, patchIds: string[], deviceIds?: string[]) {
    if (!patchIds.length || patchIds.length > MAX_IDS_PER_ACTION || patchIds.some((id) => !PATCH_ID_RE.test(id))) {
      throw new BadRequestException(`patch ids must be 1-${MAX_IDS_PER_ACTION} catalogue ids.`);
    }
    const [rows, assess, open] = await Promise.all([
      fleet(m, t), this.assessments(m, t),
      m.query(`SELECT DISTINCT device_id FROM agent_command WHERE tenant_id = $1 AND type = 'INSTALL_PATCHES' AND status = ANY($2::text[])`, [t, OPEN_COMMAND]),
    ]);
    const busy = new Set((open ?? []).map((r: any) => r.device_id));
    const byId = new Map(rows.map((f) => [f.device_id, f]));
    const targets = deviceIds?.length ? deviceIds : [...assess.keys()].filter((d) => {
      const ups = PatchService.updates(jsonOf(assess.get(d)?.raw_event));
      return patchIds.some((id) => ups.some((u) => u.id === id));
    });
    const cache = new Map<string, WindowRow[] | null>();
    const devices = [];
    for (const deviceId of targets.slice(0, MAX_ROLLOUT_DEVICES)) {
      const f = byId.get(deviceId);
      const blockers: string[] = [];
      const ups = PatchService.updates(jsonOf(assess.get(deviceId)?.raw_event));
      const missing = patchIds.filter((id) => ups.some((u) => u.id === id && !u.ambiguous));
      if (!f || !f.has_agent) blockers.push('no enrolled SecurityIQ agent');
      else {
        if (f.agent_record_status === 'revoked') blockers.push('agent revoked');
        if (!f.online) blockers.push('agent offline');
        const patch = agentView(f).modules.find((x) => x.module === 'patch');
        if (!patch) blockers.push('patch module not reported');
        else if (patch.state !== 'healthy' && patch.state !== 'degraded') blockers.push(`patch module ${patch.state}`);
      }
      if (!assess.has(deviceId)) blockers.push('no patch assessment yet');
      else if (!missing.length) blockers.push('none of these patches is missing on this device');
      if (busy.has(deviceId)) blockers.push('an INSTALL_PATCHES is already open on this device');
      const windows = await this.enforcedWindows(m, t, f?.device_group ?? null, cache);
      const notes: string[] = [];
      if (!windows || !windows.length) blockers.push('no maintenance window in the device group policy: the agent refuses every install');
      else if (!windowOpen(windows)) notes.push('outside the maintenance window now: the agent will refuse until a window opens');
      devices.push({ deviceId, hostname: f?.hostname ?? null, platform: f?.platform ?? null, deviceGroup: f?.device_group ?? null,
        patchIds: missing, eligible: blockers.length === 0, blockers, notes, windowOpenNow: windows?.length ? windowOpen(windows) : false });
    }
    return {
      patchIds, dryRun: true, devices, eligible: devices.filter((d) => d.eligible).length, blocked: devices.filter((d) => !d.eligible).length,
      truncated: targets.length > MAX_ROLLOUT_DEVICES,
      note: 'Nothing was written. Each eligible device becomes one INSTALL_PATCHES response action that a second person must approve before the eight decision gates run.',
    };
  }

  /** Propose one INSTALL_PATCHES response action per device (never approved or executed here). */
  private async propose(principal: Principal, deviceId: string, patchIds: string[], reason: string) {
    const a = await this.response.propose(principal, {
      actionType: 'INSTALL_PATCHES', targetType: 'endpoint', targetId: deviceId, automationLevel: 'one_click_approve',
      parameters: { patchIds: patchIds.join(',') }, reason,
    });
    return { deviceId, actionKey: a.actionKey, status: a.status, patchIds };
  }

  async deploy(m: EntityManager, principal: Principal, body: Record<string, unknown>) {
    const deviceIds = Array.isArray(body.device_ids) ? [...new Set(body.device_ids.map(String))] : [];
    const patchIds = Array.isArray(body.patch_ids) ? [...new Set(body.patch_ids.map(String))] : [];
    if (!deviceIds.length || deviceIds.length > MAX_DEPLOY_DEVICES) throw new BadRequestException(`device_ids must list 1-${MAX_DEPLOY_DEVICES} devices.`);
    const plan = await this.plan(m, principal.tenantId, patchIds, deviceIds);
    const proposed = [];
    for (const d of plan.devices.filter((x) => x.eligible)) proposed.push(await this.propose(principal, d.deviceId, d.patchIds, 'patch deployment'));
    await this.audit.append(m, { tenantId: principal.tenantId, actor: principal.userId, action: 'itops.patch_deploy_proposed', targetType: 'patch',
      targetId: patchIds.join(',').slice(0, 200), payload: { devices: proposed.length, skipped: plan.blocked } });
    return { proposed, skipped: plan.devices.filter((d) => !d.eligible), next: 'A second person approves each action (POST /api/v1/response/actions/:key/approve); then execute runs the eight gates and signs INSTALL_PATCHES.' };
  }

  async deployBulk(m: EntityManager, principal: Principal, patchId: string, body: Record<string, unknown>) {
    const deviceIds = Array.isArray(body.device_ids) ? body.device_ids.map(String) : undefined;
    const plan = await this.plan(m, principal.tenantId, [patchId], deviceIds);
    const eligible = plan.devices.filter((d) => d.eligible).map((d) => d.deviceId);
    if (!eligible.length) return { proposed: [], rollout: null, skipped: plan.devices, note: 'No eligible device: see each device\'s blockers.' };
    const waves = Math.min(MAX_WAVES, Math.max(1, Number(body.waves) || 1));
    if (waves === 1) {
      const proposed = [];
      for (const d of eligible) proposed.push(await this.propose(principal, d, [patchId], `bulk deployment of ${patchId}`));
      return { proposed, rollout: null, skipped: plan.devices.filter((d) => !d.eligible) };
    }
    const split = splitWaves(eligible, waves, Number(body.pilot_size) || undefined);
    const maxFailures = Math.max(0, Math.floor(Number(body.max_failures) || 0));
    const key = `RO-${Date.now().toString(36).toUpperCase()}`;
    const wave1 = [];
    for (const d of split[0]) wave1.push(await this.propose(principal, d, [patchId], `rollout ${key} wave 1`));
    const wavesJson = split.map((devices, i) => ({ wave: i + 1, devices, actions: i === 0 ? wave1.map((a) => ({ deviceId: a.deviceId, actionKey: a.actionKey })) : [],
      releasedAt: i === 0 ? new Date().toISOString() : null, releasedBy: i === 0 ? principal.userId : null }));
    // A rollout whose devices fit in one wave has released everything at creation.
    const [row] = await m.query(`INSERT INTO itops_patch_rollout (tenant_id, rollout_key, patch_ids, waves, max_failures, created_by, state)
      VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7) RETURNING *`,
    [principal.tenantId, key, [patchId], JSON.stringify(wavesJson), maxFailures, principal.userId, split.length > 1 ? 'running' : 'completed']);
    await this.audit.append(m, { tenantId: principal.tenantId, actor: principal.userId, action: 'itops.patch_rollout_created', targetType: 'patch_rollout',
      targetId: key, payload: { patchId, waves: split.map((w) => w.length), maxFailures } });
    return { proposed: wave1, rollout: await this.rolloutView(m, principal.tenantId, row), skipped: plan.devices.filter((d) => !d.eligible) };
  }

  // ── Rollouts ────────────────────────────────────────────────────────────

  private async actionStatuses(m: EntityManager, t: string, keys: string[]): Promise<Map<string, string>> {
    if (!keys.length) return new Map();
    const rows = await m.query(`SELECT action_key, status FROM response_action WHERE tenant_id = $1 AND action_key = ANY($2::text[])`, [t, keys]);
    return new Map((rows ?? []).map((r: any) => [r.action_key, r.status]));
  }

  private async rolloutView(m: EntityManager, t: string, r: any) {
    const waves: any[] = jsonOf(r.waves) ?? [];
    const keys = waves.flatMap((w) => (w.actions ?? []).map((a: any) => a.actionKey));
    const st = await this.actionStatuses(m, t, keys);
    const view = waves.map((w) => {
      const actions = (w.actions ?? []).map((a: any) => ({ ...a, status: st.get(a.actionKey) ?? 'missing' }));
      return { ...w, actions, tally: w.releasedAt ? tally(actions.map((a: any) => a.status)) : null };
    });
    const cur = view[r.current_wave - 1];
    const decision = releaseDecision(r.state, r.current_wave, view.length, cur?.tally ?? tally([]), r.max_failures);
    return { id: r.id, key: r.rollout_key, patchIds: r.patch_ids, state: r.state, currentWave: r.current_wave, totalWaves: view.length,
      maxFailures: r.max_failures, createdBy: r.created_by, createdAt: iso(r.created_at), haltedBy: r.halted_by ?? null,
      haltedAt: iso(r.halted_at), haltReason: r.halt_reason ?? null, waves: view, canRelease: decision };
  }

  private async findRollout(m: EntityManager, t: string, id: string) {
    const byKey = /^RO-[0-9A-Z]{1,20}$/.test(id);
    if (!byKey && !/^[0-9a-f-]{36}$/i.test(id)) throw new BadRequestException('id must be a rollout id or key.');
    const [r] = (await m.query(`SELECT * FROM itops_patch_rollout WHERE tenant_id = $1 AND ${byKey ? 'rollout_key' : 'id::text'} = $2 FOR UPDATE`, [t, id])) ?? [];
    if (!r) throw new NotFoundException(`No rollout '${id}'.`);
    return r;
  }

  async rollouts(m: EntityManager, t: string) {
    const rows = await m.query(`SELECT * FROM itops_patch_rollout WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 100`, [t]);
    const items = [];
    for (const r of rows ?? []) items.push(await this.rolloutView(m, t, r));
    return { items };
  }

  async release(m: EntityManager, principal: Principal, id: string) {
    const t = principal.tenantId;
    const r = await this.findRollout(m, t, id);
    const view = await this.rolloutView(m, t, r);
    if (!view.canRelease.ok) throw new BadRequestException(`Wave ${r.current_wave + 1} not released: ${view.canRelease.reason}.`);
    const waves: any[] = jsonOf(r.waves) ?? [];
    const next = waves[r.current_wave];
    const actions = [];
    for (const d of next.devices) actions.push(await this.propose(principal, d, r.patch_ids, `rollout ${r.rollout_key} wave ${next.wave}`));
    next.actions = actions.map((a) => ({ deviceId: a.deviceId, actionKey: a.actionKey }));
    next.releasedAt = new Date().toISOString();
    next.releasedBy = principal.userId;
    const last = r.current_wave + 1 >= waves.length;
    const [row] = returned(await m.query(`UPDATE itops_patch_rollout SET waves = $3::jsonb, current_wave = current_wave + 1, state = $4
      WHERE tenant_id = $1 AND id = $2 RETURNING *`, [t, r.id, JSON.stringify(waves), last ? 'completed' : 'running']));
    await this.audit.append(m, { tenantId: t, actor: principal.userId, action: 'itops.patch_rollout_released', targetType: 'patch_rollout',
      targetId: r.rollout_key, payload: { wave: next.wave, devices: next.devices.length, previous: view.canRelease.reason } });
    return this.rolloutView(m, t, row);
  }

  /**
   * Halt: no further wave, and every action of the rollout that has not been
   * executed yet is withdrawn (status rejected, approvals cleared), so the
   * gates and the dispatcher refuse it. Commands already sent finish: a
   * package manager is never killed mid-install.
   */
  async halt(m: EntityManager, principal: Principal, id: string, body: Record<string, unknown>) {
    const t = principal.tenantId;
    const reason = typeof body.reason === 'string' ? body.reason.trim().slice(0, 500) : '';
    if (!reason) throw new BadRequestException('A reason is required to halt a rollout.');
    const r = await this.findRollout(m, t, id);
    if (r.state === 'halted') throw new BadRequestException('The rollout is already halted.');
    const keys = (jsonOf<any[]>(r.waves) ?? []).flatMap((w) => (w.actions ?? []).map((a: any) => a.actionKey));
    const withdrawn = keys.length ? await m.query(`UPDATE response_action SET status = 'rejected', approved_by = '{}',
        failure_reason = $3, updated_at = now()
      WHERE tenant_id = $1 AND action_key = ANY($2::text[]) AND status IN ('proposed', 'awaiting_approval', 'approved')
      RETURNING action_key`, [t, keys, `rollout halted: ${reason}`.slice(0, 500)]) : [];
    const [row] = returned(await m.query(`UPDATE itops_patch_rollout SET state = 'halted', halted_by = $3, halted_at = now(), halt_reason = $4
      WHERE tenant_id = $1 AND id = $2 RETURNING *`, [t, r.id, principal.userId, reason]));
    const list = returned(withdrawn);
    await this.audit.append(m, { tenantId: t, actor: principal.userId, action: 'itops.patch_rollout_halted', targetType: 'patch_rollout',
      targetId: r.rollout_key, payload: { reason, withdrawn: (list ?? []).map((x: any) => x.action_key) } });
    return { ...(await this.rolloutView(m, t, row)), withdrawn: (list ?? []).map((x: any) => x.action_key) };
  }
}

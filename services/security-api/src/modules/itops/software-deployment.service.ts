import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { Principal } from '../../common/auth/principal';
import { AgentPolicyService } from '../agent-control/agent-policy.service';
import { ResponseService } from '../response/response.service';
import { globMatch } from './glob';
import { INVENTORY_SQL, agentView, byDevice, clampLimit, fleet, iso, jsonOf, softwareRows, returned } from './itops-sql';

const SOFTWARE_ID_RE = /^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/;
const MAX_DEPLOY_DEVICES = 500;
const ACTION_TYPES = ['INSTALL_SOFTWARE', 'UNINSTALL_SOFTWARE'];

/**
 * Software deployment (decision 15) over the signed package catalogue
 * (decision 4): catalogue entries point at packages uploaded with their
 * signed manifests (agent_software_package). Deploying proposes one
 * INSTALL_SOFTWARE response action per device; a second person approves,
 * the gates run, and the agent verifies the manifest and the package
 * signature before installing. No installer path, URL or command line is
 * ever sent.
 */
@Injectable()
export class SoftwareDeploymentService {
  constructor(
    private readonly audit: AuditService,
    private readonly response: ResponseService,
    private readonly policies: AgentPolicyService,
  ) {}

  private async packages(m: EntityManager, t: string) {
    return (await m.query(`SELECT software_id, platform, arch, format, sha256, size, product, published_by, published_at
      FROM agent_software_package WHERE tenant_id = $1 ORDER BY software_id, platform, arch`, [t])) ?? [];
  }

  async catalog(m: EntityManager, t: string, q: Record<string, unknown>) {
    const [entries, pkgs] = await Promise.all([
      m.query(`SELECT * FROM itops_software_catalog WHERE tenant_id = $1 AND ($2::boolean OR active) ORDER BY active DESC, name`, [t, q.include_inactive === 'true']),
      this.packages(m, t),
    ]);
    const byId = new Map<string, any[]>();
    for (const p of pkgs) byId.set(p.software_id, [...(byId.get(p.software_id) ?? []), p]);
    const items = (entries ?? []).map((e: any) => {
      const packages = (byId.get(e.software_id) ?? []).map((p: any) => ({ platform: p.platform, arch: p.arch, format: p.format,
        sha256: p.sha256, size: Number(p.size), product: jsonOf(p.product) ?? {}, publishedAt: iso(p.published_at) }));
      return { id: e.id, softwareId: e.software_id, name: e.name, publisher: e.publisher, version: e.version, category: e.category,
        description: e.description, active: e.active, createdBy: e.created_by, createdAt: iso(e.created_at),
        deactivatedBy: e.deactivated_by ?? null, deactivatedAt: iso(e.deactivated_at), packages,
        deployable: e.active && packages.length > 0,
        reason: !e.active ? 'deactivated' : packages.length ? null : 'no signed package uploaded for this softwareId (Agent Fleet, software packages)' };
    });
    const catalogued = new Set((entries ?? []).filter((e: any) => e.active).map((e: any) => e.software_id));
    return { items, uncataloguedPackages: [...byId.keys()].filter((id) => !catalogued.has(id)) };
  }

  async addEntry(m: EntityManager, t: string, actor: string, body: Record<string, unknown>) {
    const softwareId = String(body.software_id ?? '');
    if (!SOFTWARE_ID_RE.test(softwareId)) throw new BadRequestException('software_id must match the package catalogue id syntax [0-9A-Za-z.+_-], 1-64 characters.');
    const name = typeof body.name === 'string' ? body.name.trim() : '';
    if (!name || name.length > 200) throw new BadRequestException('name must be 1-200 characters.');
    const str = (v: unknown, max: number) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
    const [row] = (await m.query(`INSERT INTO itops_software_catalog (tenant_id, software_id, name, publisher, version, category, description, created_by)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING RETURNING *`,
    [t, softwareId, name, str(body.publisher, 200), str(body.version, 64), str(body.category, 64) || 'application', str(body.description, 2000), actor])) ?? [];
    if (!row) throw new BadRequestException(`An active catalogue entry for '${softwareId}' already exists.`);
    await this.audit.append(m, { tenantId: t, actor, action: 'itops.software_catalogued', targetType: 'software', targetId: softwareId, payload: { name } });
    return row;
  }

  async deactivate(m: EntityManager, t: string, actor: string, id: string) {
    if (!/^[0-9a-f-]{36}$/i.test(id)) throw new BadRequestException('id must be a catalogue entry id.');
    const [row] = returned(await m.query(`UPDATE itops_software_catalog SET active = false, deactivated_by = $3, deactivated_at = now()
      WHERE tenant_id = $1 AND id = $2 AND active RETURNING *`, [t, id, actor])) ?? [];
    if (!row) throw new NotFoundException(`No active catalogue entry '${id}'.`);
    await this.audit.append(m, { tenantId: t, actor, action: 'itops.software_deactivated', targetType: 'software', targetId: row.software_id, payload: {} });
    return row;
  }

  /** The `software` section the device group's agents enforce. */
  private async softwareSection(m: EntityManager, t: string, group: string | null, cache: Map<string, any>) {
    const key = group ?? '';
    if (!cache.has(key)) {
      const p = await this.policies.targetFor(m, t, group);
      cache.set(key, { version: p?.version ?? null, section: jsonOf(p?.sections?.software) ?? null });
    }
    return cache.get(key);
  }

  async plan(m: EntityManager, t: string, body: Record<string, unknown>) {
    const softwareId = String(body.software_id ?? '');
    if (!SOFTWARE_ID_RE.test(softwareId)) throw new BadRequestException('software_id must be a catalogue software id.');
    const [entry] = (await m.query(`SELECT * FROM itops_software_catalog WHERE tenant_id = $1 AND software_id = $2 AND active`, [t, softwareId])) ?? [];
    if (!entry) throw new BadRequestException(`'${softwareId}' is not an active catalogue entry.`);
    const pkgs = (await this.packages(m, t)).filter((p: any) => p.software_id === softwareId);
    const [rows, inv] = await Promise.all([fleet(m, t), byDevice<any>(m, INVENTORY_SQL, t)]);
    const wanted = Array.isArray(body.device_ids) ? new Set(body.device_ids.map(String)) : null;
    const productName = (jsonOf<any>(pkgs[0]?.product) ?? {}).name || entry.name;
    const cache = new Map<string, any>();
    const devices = [];
    for (const f of rows.filter((x) => x.has_agent && (!wanted || wanted.has(x.device_id))).slice(0, MAX_DEPLOY_DEVICES)) {
      const blockers: string[] = [];
      if (!pkgs.some((p: any) => p.platform === f.platform)) blockers.push(`no signed package for ${f.platform}`);
      if (f.agent_record_status === 'revoked') blockers.push('agent revoked');
      if (!f.online) blockers.push('agent offline');
      const mod = agentView(f).modules.find((x) => x.module === 'software');
      if (!mod) blockers.push('software module not reported');
      else if (mod.state === 'unsupported' || mod.state === 'failed' || mod.state === 'disabled') blockers.push(`software module ${mod.state}`);
      const pol = await this.softwareSection(m, t, f.device_group ?? null, cache);
      const allowed = Array.isArray(pol.section?.allowed_publishers) ? pol.section.allowed_publishers : [];
      if (!allowed.length) blockers.push('the device group policy has no software.allowed_publishers: the agent refuses every install');
      const deny = Array.isArray(pol.section?.deny) ? pol.section.deny : [];
      if (deny.some((g: string) => typeof g === 'string' && globMatch(g, productName))) blockers.push('the product is on the policy deny list');
      const installed = softwareRows(inv.get(f.device_id)).find((s) => globMatch(productName, s.name));
      devices.push({ deviceId: f.device_id, hostname: f.hostname, platform: f.platform, deviceGroup: f.device_group ?? null,
        eligible: blockers.length === 0 && !installed, blockers, alreadyInstalled: installed ? { name: installed.name, version: installed.version } : null });
    }
    return { softwareId, name: entry.name, dryRun: true, devices, eligible: devices.filter((d) => d.eligible).length,
      note: 'Nothing was written. Each eligible device becomes one INSTALL_SOFTWARE response action; a second person approves it before the eight gates run.' };
  }

  async deploy(m: EntityManager, principal: Principal, body: Record<string, unknown>) {
    if (!Array.isArray(body.device_ids) || !body.device_ids.length || body.device_ids.length > MAX_DEPLOY_DEVICES) {
      throw new BadRequestException(`device_ids must list 1-${MAX_DEPLOY_DEVICES} devices.`);
    }
    const plan = await this.plan(m, principal.tenantId, body);
    const proposed = [];
    for (const d of plan.devices.filter((x) => x.eligible)) {
      const a = await this.response.propose(principal, {
        actionType: 'INSTALL_SOFTWARE', targetType: 'endpoint', targetId: d.deviceId, automationLevel: 'one_click_approve',
        parameters: { softwareId: plan.softwareId },
      });
      proposed.push({ deviceId: d.deviceId, actionKey: a.actionKey, status: a.status });
    }
    await this.audit.append(m, { tenantId: principal.tenantId, actor: principal.userId, action: 'itops.software_deploy_proposed', targetType: 'software',
      targetId: plan.softwareId, payload: { devices: proposed.length } });
    return { softwareId: plan.softwareId, proposed, skipped: plan.devices.filter((d) => !d.eligible) };
  }

  private static stage(actionStatus: string, commandStatus: string | null): string {
    if (commandStatus === 'succeeded') return 'succeeded';
    if (['failed', 'rejected', 'unsupported', 'expired'].includes(commandStatus ?? '') || actionStatus === 'failed') return 'failed';
    if (commandStatus) return 'executing';
    if (actionStatus === 'rejected') return 'withdrawn';
    if (actionStatus === 'approved' || actionStatus === 'awaiting_approval' || actionStatus === 'executing') return actionStatus === 'executing' ? 'executing' : 'approved';
    if (actionStatus === 'completed') return 'succeeded';
    return 'proposed';
  }

  async deployments(m: EntityManager, t: string, q: Record<string, unknown>) {
    const rows = await m.query(`
      SELECT a.action_key, a.action_type, a.target_id, a.status, a.parameters, a.requested_by, a.approved_by, a.created_at, a.executed_at,
             c.id AS command_id, c.status AS command_status, c.result, c.finished_at
        FROM response_action a
        LEFT JOIN LATERAL (SELECT id, status, result, finished_at FROM agent_command c
                            WHERE c.tenant_id = a.tenant_id AND c.response_action_id = a.id ORDER BY issued_at DESC LIMIT 1) c ON true
       WHERE a.tenant_id = $1 AND a.action_type = ANY($2::text[])
       ORDER BY a.created_at DESC LIMIT $3`, [t, ACTION_TYPES, clampLimit(q.limit, 200, 2000)]);
    return { items: (rows ?? []).map((r: any) => ({
      actionKey: r.action_key, type: r.action_type, deviceId: r.target_id, softwareId: (jsonOf<any>(r.parameters) ?? {}).softwareId ?? null,
      actionStatus: r.status, stage: SoftwareDeploymentService.stage(r.status, r.command_status), requestedBy: r.requested_by,
      approvedBy: r.approved_by ?? [], createdAt: iso(r.created_at), executedAt: iso(r.executed_at), commandId: r.command_id ?? null,
      commandStatus: r.command_status ?? null, detail: (jsonOf<any>(r.result) ?? {}).detail ?? null, finishedAt: iso(r.finished_at),
    })) };
  }

  async funnel(m: EntityManager, t: string) {
    const { items } = await this.deployments(m, t, { limit: 2000 });
    const stages = ['proposed', 'approved', 'executing', 'succeeded', 'failed', 'withdrawn'];
    const counts = Object.fromEntries(stages.map((s) => [s, items.filter((i: any) => i.stage === s).length]));
    const reachedApproval = items.filter((i: any) => i.stage !== 'proposed' && i.stage !== 'withdrawn').length;
    return { total: items.length, stages: counts, funnel: [
      { step: 'proposed', count: items.length },
      { step: 'approved', count: reachedApproval },
      { step: 'sent to agent', count: items.filter((i: any) => i.commandId).length },
      { step: 'succeeded', count: counts.succeeded },
    ] };
  }

  async providers(m: EntityManager, t: string) {
    const [pkgs, rows] = await Promise.all([this.packages(m, t), fleet(m, t)]);
    const cache = new Map<string, any>();
    const out = [];
    for (const platform of ['windows', 'linux', 'darwin']) {
      const devices = rows.filter((f) => f.has_agent && f.platform === platform && f.agent_record_status !== 'revoked');
      const healthy = devices.filter((f) => {
        const mod = agentView(f).modules.find((x) => x.module === 'software');
        return f.online && mod && (mod.state === 'healthy' || mod.state === 'degraded');
      });
      const groups = [...new Set(devices.map((f) => f.device_group ?? null))];
      const withPublishers: string[] = [];
      for (const g of groups) {
        const s = await this.softwareSection(m, t, g, cache);
        if (Array.isArray(s.section?.allowed_publishers) && s.section.allowed_publishers.length) withPublishers.push(g ?? '(default)');
      }
      const packages = pkgs.filter((p: any) => p.platform === platform).length;
      const issues: string[] = [];
      if (!packages) issues.push('no signed package uploaded for this platform');
      if (!healthy.length) issues.push('no online device with a working software module');
      if (groups.length && !withPublishers.length) issues.push('no device group policy sets software.allowed_publishers');
      if (platform !== 'windows') issues.push('the agent installs MSI packages on Windows only; Linux and macOS installers are not implemented (CONTRACTS.md, Command support by OS)');
      out.push({ provider: `securityiq-agent/${platform}`, platform, packages, devices: devices.length, softwareModuleReady: healthy.length,
        groupsWithAllowedPublishers: withPublishers, ready: platform === 'windows' && issues.length === 0, issues });
    }
    return { items: out, note: 'SecurityIQ deploys through its own agent only: signed manifest, package hash and Authenticode signature checked on the device.' };
  }
}

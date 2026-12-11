import { BadRequestException, Inject, Injectable, Logger, NotFoundException, Optional } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { PUSHED_ARTIFACT_KINDS } from './artifacts/artifact-ref';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from './agent-control.config';
import { AgentPolicyService } from './agent-policy.service';
import { CommandKeyService } from './keys/command-key.service';
import { commandKeySha256 } from './wire/key-rotation';
import { LIST_AUTO_QUARANTINE_SQL, autoQuarantineView } from './wire/auto-quarantine';
import {
  DEVICE_LIST_SQL, DEVICE_STATES, FLEET_AUTO_QUARANTINE_24H_SQL, FLEET_AUTO_QUARANTINE_DETECTIONS_24H_SQL, FLEET_COUNTS_SQL, FLEET_DEVICE_SQL,
  FLEET_MODULE_HEALTH_SQL, FLEET_VERSIONS_SQL, FleetQueryError, POLICIES_PAGED_SQL, POLICY_BY_VERSION_SQL,
  POLICY_GROUP_TARGETS_SQL, RECENT_COMMANDS_SQL, RELEASES_SQL, RESPONSE_ACTION_KEYS_SQL, ROTATION_PENDING_DEVICES_SQL,
  SOFTWARE_PACKAGES_SQL, compareVersionsDesc, deviceView, groupParam, oneOf, pageOf, pageParams, searchParam,
} from './wire/fleet-sql';

const MAX_ROWS = 2000;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Read models for the console's "Agent Fleet" section (decision 12; shapes
 * from docs/agent/proposals/console-missing-apis.md). Every method runs in
 * the caller's tenant transaction (`manager` from TenantContext; forced RLS)
 * and filters by `tenantId` as well. Query parameters are checked here (400
 * naming the parameter) and reach SQL only as bind parameters. Nothing
 * returned is a secret, token, key or command signature.
 */
@Injectable()
export class AgentFleetService {
  private readonly logger = new Logger('agent-fleet');

  constructor(
    private readonly policies: AgentPolicyService,
    @Optional() private readonly keys?: CommandKeyService,
    @Optional() @Inject(AGENT_CONTROL_CONFIG) private readonly config?: AgentControlConfig,
  ) {}

  /** Seconds after which a device is `stale`: the response-action heartbeat age. */
  staleAfterSeconds(): number {
    return this.config?.respondHeartbeatMaxAgeSeconds ?? 300;
  }

  private q<T>(fn: () => T): T {
    try {
      return fn();
    } catch (err) {
      if (err instanceof FleetQueryError) throw new BadRequestException(err.message);
      throw err;
    }
  }

  /**
   * The tenant's current command key SHA-256: the active rotation's new key,
   * else the key the tenant signs with. '' when it cannot be determined (the
   * device list then says `reports_current_key: null`, never a guess).
   */
  private async currentKeySha256(m: EntityManager, tenantId: string): Promise<string> {
    if (!this.keys) return '';
    try {
      const rotation = await this.keys.rotationFor(m, tenantId);
      if (rotation?.state === 'active') return rotation.newKeySha256;
      const signer = await this.keys.signerFor(tenantId);
      return commandKeySha256(signer.publicKeyBytes());
    } catch (err) {
      this.logger.warn(`tenant ${tenantId}: current command key unknown for the fleet view: ${(err as Error)?.message ?? err}`);
      return '';
    }
  }

  private async cteParams(m: EntityManager, tenantId: string): Promise<[string, number, string]> {
    return [tenantId, this.staleAfterSeconds(), await this.currentKeySha256(m, tenantId)];
  }

  /** console-missing-apis.md §2, plus `auto_quarantine_24h` (decision 10). */
  async overview(m: EntityManager, tenantId: string) {
    const p = await this.cteParams(m, tenantId);
    const [counts] = (await m.query(FLEET_COUNTS_SQL, p)) ?? [];
    const health = (await m.query(FLEET_MODULE_HEALTH_SQL, p)) ?? [];
    const versions = (await m.query(FLEET_VERSIONS_SQL, [tenantId])) ?? [];
    const aq = (await m.query(FLEET_AUTO_QUARANTINE_24H_SQL, [tenantId])) ?? [];
    const aqDetections = (await m.query(FLEET_AUTO_QUARANTINE_DETECTIONS_24H_SQL, [tenantId])) ?? [];
    const modules = new Map<string, Record<string, number>>();
    for (const r of health) {
      const states = modules.get(r.module) ?? {};
      states[r.state || 'unknown'] = Number(r.devices);
      modules.set(r.module, states);
    }
    const n = (k: string) => Number(counts?.[k] ?? 0);
    return {
      generated_at: new Date().toISOString(),
      stale_after_seconds: this.staleAfterSeconds(),
      total: n('total'),
      states: { online: n('online'), stale: n('stale'), isolated: n('isolated'), revoked: n('revoked'), reenrolment_needed: n('reenrolment_needed') },
      modules: [...modules.entries()].map(([module, states]) => ({ module, states })),
      agent_versions: versions.map((r: any) => ({ version: r.version, devices: Number(r.devices) }))
        .sort((a: any, b: any) => compareVersionsDesc(a.version, b.version)),
      auto_quarantine_24h: {
        quarantined: Number(aq.find((r: any) => r.outcome === 'quarantined')?.n ?? 0),
        failed: Number(aq.find((r: any) => r.outcome === 'failed')?.n ?? 0),
        // As the detections reported it, including skipped and rate_limited.
        detections: Object.fromEntries(aqDetections.filter((r: any) => typeof r.status === 'string').map((r: any) => [r.status, Number(r.n)])),
      },
    };
  }

  /** console-missing-apis.md §1. Query: q (≤ 200), state, device_group (exact), limit (1–500, default 50), offset. */
  async devices(m: EntityManager, tenantId: string, query: Record<string, unknown>) {
    const f = this.q(() => {
      const group = groupParam(query.device_group);
      if (group === '-') throw new FleetQueryError('device_group must be a group name.');
      return {
        search: searchParam(query.q), state: oneOf('state', query.state, DEVICE_STATES), group,
        page: pageParams(query.limit, query.offset, 500, 50),
      };
    });
    const rows = (await m.query(DEVICE_LIST_SQL, [...(await this.cteParams(m, tenantId)), f.search, f.state, f.group, f.page.limit, f.page.offset])) ?? [];
    const page = pageOf(rows, deviceView, f.page);
    return { items: page.items, total: page.total, stale_after_seconds: this.staleAfterSeconds(), limit: page.limit, offset: page.offset, next_offset: page.next_offset };
  }

  /** One device: its list item, target and applied policy, recent commands with results, automatic quarantines. */
  async device(m: EntityManager, tenantId: string, deviceId: string, query: Record<string, unknown> = {}) {
    const [row] = (await m.query(FLEET_DEVICE_SQL, [...(await this.cteParams(m, tenantId)), deviceId])) ?? [];
    if (!row) throw new NotFoundException(`Device ${String(deviceId).slice(0, 64)} has no enrolled agent.`);
    const n = this.q(() => pageParams(query.commands, 0, 100, 20).limit);
    const commands = (await m.query(RECENT_COMMANDS_SQL, [tenantId, deviceId, n])) ?? [];
    const keys = await this.responseActionKeys(m, tenantId, commands.map((c: any) => c.response_action_id));
    const quarantines = (await m.query(LIST_AUTO_QUARANTINE_SQL, [tenantId, deviceId, '', '', 20, 0])) ?? [];
    const target = await this.policies.targetFor(m, tenantId, row.device_group ?? null);
    return {
      device: deviceView(row),
      stale_after_seconds: this.staleAfterSeconds(),
      policy: {
        target_version: target ? String(target.version) : null, target_device_group: target?.deviceGroup ?? null,
        applied_version: row.policy_version_applied === null || row.policy_version_applied === undefined ? null : String(row.policy_version_applied),
      },
      recent_commands: commands.map((c: any) => ({
        id: c.id, type: c.type, params: c.params ?? {}, status: c.status, result: c.result ?? null,
        issued_by: c.issued_by, issued_at: c.issued_at, delivered_at: c.delivered_at ?? null, finished_at: c.finished_at ?? null,
        response_action_id: c.response_action_id ?? null, response_action_key: keys.get(c.response_action_id) ?? null,
      })),
      auto_quarantines: quarantines.map(autoQuarantineView),
    };
  }

  /** response_action_id → action_key for this tenant (console-missing-apis.md §7). */
  async responseActionKeys(m: EntityManager, tenantId: string, ids: unknown[]): Promise<Map<string, string>> {
    const uuids = [...new Set(ids.filter((id): id is string => typeof id === 'string' && UUID_RE.test(id)))];
    if (!uuids.length) return new Map();
    const rows = (await m.query(RESPONSE_ACTION_KEYS_SQL, [tenantId, uuids])) ?? [];
    return new Map(rows.map((r: any) => [r.id, r.action_key] as [string, string]));
  }

  async autoQuarantines(m: EntityManager, tenantId: string, query: Record<string, unknown>, deviceId = '') {
    const f = this.q(() => ({
      device: deviceId || searchParam(query.device_id, 'device_id', 256),
      outcome: oneOf('outcome', query.outcome, ['quarantined', 'failed']),
      search: searchParam(query.q),
      page: pageParams(query.limit, query.offset),
    }));
    const rows = (await m.query(LIST_AUTO_QUARANTINE_SQL, [tenantId, f.device, f.outcome, f.search, f.page.limit, f.page.offset])) ?? [];
    return pageOf(rows, autoQuarantineView, f.page);
  }

  // ── Policies ────────────────────────────────────────────────────────────

  private static parsedSections(raw: unknown): Record<string, unknown> {
    const obj = (typeof raw === 'string' ? JSON.parse(raw) : raw ?? {}) as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj)) {
      // Stored as the exact JSON text that was signed.
      try { out[k] = typeof v === 'string' ? JSON.parse(v) : v; } catch { out[k] = v; }
    }
    return out;
  }

  private static policyView(r: { version: unknown; device_group?: unknown; sections: unknown; created_by: unknown; created_at: unknown }) {
    const content = AgentFleetService.parsedSections(r.sections);
    return {
      version: String(r.version), device_group: (r.device_group as string) ?? null, sections: Object.keys(content),
      created_by: r.created_by, created_at: r.created_at, content,
    };
  }

  /** Published policies, newest first, paged; `device_group` '' = all, '-' = tenant default only. */
  async policyHistory(m: EntityManager, tenantId: string, query: Record<string, unknown>) {
    const f = this.q(() => ({ group: groupParam(query.device_group), page: pageParams(query.limit, query.offset) }));
    const rows = (await m.query(POLICIES_PAGED_SQL, [tenantId, f.group, f.page.limit, f.page.offset])) ?? [];
    return pageOf(rows, (r) => ({
      version: String(r.version), device_group: r.device_group ?? null,
      sections: Object.keys((typeof r.sections === 'string' ? JSON.parse(r.sections) : r.sections) ?? {}),
      created_by: r.created_by, created_at: r.created_at,
    }), f.page);
  }

  /**
   * The policy devices of `device_group` receive (absent = the tenant
   * default): the group's newest, else the newest default; with content.
   * `inherited: true` when the group has no policy of its own.
   */
  async policyFor(m: EntityManager, tenantId: string, query: Record<string, unknown>) {
    const group = this.q(() => groupParam(query.device_group));
    const g = group === '' || group === '-' ? null : group;
    const p = await this.policies.targetFor(m, tenantId, g);
    if (!p) throw new NotFoundException(g ? `No policy applies to device group ${g} (and no tenant default).` : 'No tenant default policy has been published.');
    return {
      ...AgentFleetService.policyView({ version: p.version, device_group: p.deviceGroup, sections: p.sections, created_by: p.createdBy, created_at: p.createdAt }),
      requested_device_group: g, inherited: g !== null && (p.deviceGroup ?? null) === null,
    };
  }

  /** console-missing-apis.md §3. */
  async policyVersion(m: EntityManager, tenantId: string, version: string) {
    if (!/^[1-9][0-9]{0,17}$/.test(String(version ?? ''))) throw new BadRequestException('version must be a positive integer.');
    const [r] = (await m.query(POLICY_BY_VERSION_SQL, [tenantId, version])) ?? [];
    if (!r) throw new NotFoundException(`No policy version ${version}.`);
    return AgentFleetService.policyView(r);
  }

  /** Each group with a policy (null = tenant default), its newest version and how many devices target it. */
  async policyGroups(m: EntityManager, tenantId: string) {
    const rows = (await m.query(POLICY_GROUP_TARGETS_SQL, [tenantId])) ?? [];
    return { items: rows.map((r: any) => ({ device_group: r.device_group ?? null, latest_version: String(r.latest_version), devices: Number(r.devices) })) };
  }

  // ── Releases, software, rotation ────────────────────────────────────────

  /** console-missing-apis.md §4. Query: optional kind. Newest first. */
  async releases(m: EntityManager, tenantId: string, query: Record<string, unknown>) {
    const kind = this.q(() => oneOf('kind', query.kind, PUSHED_ARTIFACT_KINDS));
    const rows = (await m.query(RELEASES_SQL, [tenantId, kind, MAX_ROWS])) ?? [];
    return { items: rows.map((r: any) => ({
      kind: r.kind, version: r.version, platform: r.platform, arch: r.arch, sha256: r.sha256, size: Number(r.size),
      created_by: r.published_by, created_at: r.published_at,
    })) };
  }

  /** console-missing-apis.md §5. */
  async softwarePackages(m: EntityManager, tenantId: string) {
    const rows = (await m.query(SOFTWARE_PACKAGES_SQL, [tenantId, MAX_ROWS])) ?? [];
    return { items: rows.map((r: any) => ({
      software_id: r.software_id, platform: r.platform, arch: r.arch, format: r.format, sha256: r.sha256, size: Number(r.size),
      product: (typeof r.product === 'string' ? JSON.parse(r.product) : r.product) ?? {}, msi_product_code: r.msi_product_code ?? null,
      created_by: r.published_by, created_at: r.published_at,
    })) };
  }

  /** console-missing-apis.md §6: 404 when no rotation is active. Paged (limit 1–500, default 500). */
  async rotationPendingDevices(m: EntityManager, tenantId: string, query: Record<string, unknown>) {
    const page = this.q(() => pageParams(query.limit, query.offset, 500, 500));
    const rotation = this.keys ? await this.keys.rotationFor(m, tenantId) : null;
    if (rotation?.state !== 'active') throw new NotFoundException('No rotation in progress.');
    const rows = (await m.query(ROTATION_PENDING_DEVICES_SQL, [tenantId, page.limit, page.offset])) ?? [];
    return pageOf(rows, (r) => ({
      device_id: r.device_id, hostname: r.hostname, reported_sha256: r.reported_sha256 ?? null,
      last_heartbeat_at: r.last_heartbeat_at ?? null, needs_reenrolment: r.needs_reenrolment === true,
    }), page);
  }
}

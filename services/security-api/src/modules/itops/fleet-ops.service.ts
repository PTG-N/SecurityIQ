import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { CommandKeyService } from '../agent-control/keys/command-key.service';
import { ConfigEnforcementService } from '../agent-control/config/config.service';
import { FirewallService } from '../agent-control/firewall/firewall.service';
import { CAPABILITY_MAP, coverageSummary } from '../coverage/capability-map';
import { HygieneService } from './hygiene.service';
import {
  LATEST_ASSESSMENT_SQL, LATEST_POSTURE_SQL, VULN_COUNTS_SQL, agentView, byDevice, clampLimit, encryptionState, fleet,
  hardwareView, iso, jsonOf, table, returned } from './itops-sql';

const DEVICE_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const SENSOR_DEADLINE_DAYS = 7;
const USB_TYPES = ['device_connect', 'device_blocked', 'device_disconnect'];

/** SecurityIQ's own deployable components ("tools"). */
const TOOLS = [
  { key: 'agent', name: 'SecurityIQ endpoint agent', runsOn: 'every managed Windows, Linux and macOS device',
    install: { windows: 'scripts/install-agent.ps1 -Server <url> -CaFile <ca.pem> -TokenFile <token file> (MSI or binary)',
      linux: 'scripts/install-agent.sh --server <url> --ca <ca.pem> --package securityiq-agent_<version>_amd64.deb (token in SECURITYIQ_ENROLMENT_SECRET_FILE)',
      darwin: 'scripts/package-macos.sh builds the signed .pkg; install with the same server, CA and token file' },
    docs: 'docs/agent/DEPLOY-INTERNAL.md', updates: 'signed agent binaries published as ARTIFACT_KIND_AGENT_BINARY releases; agents update themselves after verifying the signature' },
  { key: 'scanner', name: 'SecurityIQ network scanner node', runsOn: 'one Linux host per scanned network segment',
    install: { linux: 'build agent/securityiq-agent/cmd/scanner; register with a one-time scanner token (Network scan, scanners)' },
    docs: 'docs/agent/SCANNER.md', updates: 'rebuilt and redeployed by IT; the server records each scanner version at check-in' },
  { key: 'accessgw', name: 'SecurityIQ access gateway', runsOn: 'one host in front of each group of internal applications',
    install: { linux: 'build agent/securityiq-agent/cmd/accessgw; register with a one-time registration code (Access, gateways)' },
    docs: 'docs/agent/ZTNA-SWG-DESIGN.md', updates: 'rebuilt and redeployed by IT; the gateway polls its signed policy' },
] as const;

/**
 * Endpoint management operations, sensor rollout and the per-device views
 * that combine several agent modules (decision 15). Reads SecurityIQ data
 * only. The only writes are records: endpoint rows (sync, lifecycle) and
 * install-request tickets. Nothing here sends anything to a device.
 */
@Injectable()
export class FleetOpsService {
  constructor(
    private readonly audit: AuditService,
    private readonly hygiene: HygieneService,
    private readonly config: ConfigEnforcementService,
    private readonly firewall: FirewallService,
    private readonly keys: CommandKeyService,
  ) {}

  private async commandKeyReady(m: EntityManager, t: string): Promise<{ ready: boolean; detail: string }> {
    try {
      await this.keys.tenantSigner(m, t);
      return { ready: true, detail: 'command-signing key available' };
    } catch (err) {
      return { ready: false, detail: `command-signing key unavailable: ${(err as Error).message}`.slice(0, 300) };
    }
  }

  private async agentReleases(m: EntityManager, t: string) {
    return (await m.query(`SELECT version, platform, arch, sha256, size, published_by, published_at FROM agent_artifact_release
      WHERE tenant_id = $1 AND kind = 'ARTIFACT_KIND_AGENT_BINARY' ORDER BY version_key DESC, platform, arch LIMIT 50`, [t])) ?? [];
  }

  private async activeTokens(m: EntityManager, t: string) {
    // Never the token or its hash: label, expiry and use only.
    return (await m.query(`SELECT id, label, expires_at, created_by, created_at,
        (SELECT count(*)::int FROM agent_enrolment_token_use u WHERE u.tenant_id = k.tenant_id AND u.token_id = k.id) AS uses
      FROM agent_enrolment_token k WHERE tenant_id = $1 AND revoked_at IS NULL AND expires_at > now() AND used_at IS NULL
      ORDER BY expires_at DESC LIMIT 50`, [t]).catch(async () => m.query(`SELECT id, label, expires_at, created_by, created_at FROM agent_enrolment_token
      WHERE tenant_id = $1 AND revoked_at IS NULL AND expires_at > now() AND used_at IS NULL ORDER BY expires_at DESC LIMIT 50`, [t]))) ?? [];
  }

  // ── Deployment (endpoint-management/deployment/*) ───────────────────────

  async capabilities(m: EntityManager, t: string) {
    const [[counts], key] = await Promise.all([m.query(`SELECT
        (SELECT count(*)::int FROM agent_artifact_release WHERE tenant_id = $1 AND kind = 'ARTIFACT_KIND_AGENT_BINARY') AS agent_releases,
        (SELECT count(DISTINCT software_id)::int FROM agent_software_package WHERE tenant_id = $1) AS software_packages,
        (SELECT count(*)::int FROM config_baseline WHERE tenant_id = $1) AS config_baselines,
        (SELECT count(*)::int FROM firewall_policy WHERE tenant_id = $1) AS firewall_policies,
        (SELECT count(*)::int FROM itops_maintenance_window WHERE tenant_id = $1 AND state = 'approved') AS maintenance_windows,
        (SELECT count(*)::int FROM device_agent WHERE tenant_id = $1 AND status <> 'revoked') AS agents`, [t]), this.commandKeyReady(m, t)]);
    return {
      commandKey: key,
      items: [
        { key: 'agent', what: 'Install and update the SecurityIQ agent', how: 'signed installer + fleet enrolment token; signed self-update', count: counts.agent_releases, unit: 'agent releases' },
        { key: 'software', what: 'Install and uninstall approved software', how: 'INSTALL_SOFTWARE / UNINSTALL_SOFTWARE from the signed package catalogue, two-person approval', count: counts.software_packages, unit: 'signed packages' },
        { key: 'patches', what: 'OS and third-party patches', how: 'INSTALL_PATCHES inside approved maintenance windows, two-person approval, staged rollouts', count: counts.maintenance_windows, unit: 'approved maintenance windows' },
        { key: 'configuration', what: 'Configuration baselines', how: 'APPLY_CONFIG_BASELINE from the fixed remediation catalogue', count: counts.config_baselines, unit: 'baselines' },
        { key: 'firewall', what: 'Host firewall rules', how: 'APPLY_FIREWALL_POLICY rollouts', count: counts.firewall_policies, unit: 'firewall policies' },
      ],
      agents: counts.agents,
      notSupported: ['running arbitrary scripts or commands', 'installing anything not in the signed catalogue', 'remote installation on a device without the agent (see sensor rollout)'],
    };
  }

  async enrolmentPackage(m: EntityManager, t: string) {
    const [releases, tokens, key] = await Promise.all([this.agentReleases(m, t), this.activeTokens(m, t), this.commandKeyReady(m, t)]);
    const server = process.env.AGENT_PUBLIC_URL || process.env.SECURITYIQ_PUBLIC_URL || null;
    return {
      server: server ?? 'not configured (AGENT_PUBLIC_URL)',
      releases: releases.map((r: any) => ({ ...r, size: Number(r.size), published_at: iso(r.published_at) })),
      tokens: tokens.map((k: any) => ({ id: k.id, label: k.label, expiresAt: iso(k.expires_at), createdBy: k.created_by, uses: k.uses ?? null })),
      commandKey: key,
      install: TOOLS[0].install,
      ready: releases.length > 0 && tokens.length > 0 && key.ready,
      notes: [
        'The enrolment secret is never shown here; create or copy it in Agent Fleet, enrolment tokens.',
        'The control plane CA (ca.pem) is required by the installer; the agent never trusts system roots.',
      ],
    };
  }

  async tools(m: EntityManager, t: string) {
    const [releases, [counts]] = await Promise.all([this.agentReleases(m, t), m.query(`SELECT
      (SELECT count(*)::int FROM network_scanner WHERE tenant_id = $1) AS scanners,
      (SELECT count(*)::int FROM access_gateway WHERE tenant_id = $1) AS gateways,
      (SELECT count(*)::int FROM device_agent WHERE tenant_id = $1 AND status <> 'revoked') AS agents`, [t])]);
    const deployed: Record<string, number> = { agent: counts.agents, scanner: counts.scanners, accessgw: counts.gateways };
    return { items: TOOLS.map((tool) => ({ key: tool.key, name: tool.name, runsOn: tool.runsOn, deployed: deployed[tool.key] ?? 0,
      latestRelease: tool.key === 'agent' ? (releases[0]?.version ?? null) : null, docs: tool.docs })) };
  }

  async toolPackage(m: EntityManager, t: string, key: string) {
    const tool = TOOLS.find((x) => x.key === key);
    if (!tool) throw new NotFoundException(`Unknown tool '${String(key).slice(0, 32)}'. Tools: ${TOOLS.map((x) => x.key).join(', ')}.`);
    if (tool.key === 'agent') return { tool: tool.key, name: tool.name, ...(await this.enrolmentPackage(m, t)), docs: tool.docs, updates: tool.updates };
    const rows = tool.key === 'scanner'
      ? await m.query(`SELECT name, hostname, version, status, last_seen_at FROM network_scanner WHERE tenant_id = $1 ORDER BY name`, [t]).catch(() => [])
      : await m.query(`SELECT gateway_key AS name, address, enabled, device_id FROM access_gateway WHERE tenant_id = $1 ORDER BY gateway_key`, [t]).catch(() => []);
    return { tool: tool.key, name: tool.name, runsOn: tool.runsOn, install: tool.install, docs: tool.docs, updates: tool.updates,
      instances: rows ?? [], binaryDownload: 'not served by the API: build from the repository at the released tag (no unsigned binaries are distributed)' };
  }

  // ── Owners ──────────────────────────────────────────────────────────────

  async owners(m: EntityManager, t: string, q: Record<string, unknown>) {
    const rows = await m.query(`
      SELECT e.device_id, e.hostname, e.platform, e.owner_principal_id, p.display_name, p.email, p.department, e.primary_owner,
             a.status AS agent_status
        FROM endpoint e
        LEFT JOIN identity_principal p ON p.tenant_id = e.tenant_id AND p.id = e.owner_principal_id
        LEFT JOIN device_agent a ON a.tenant_id = e.tenant_id AND a.device_id = e.device_id
       WHERE e.tenant_id = $1
         AND ($2::text = '' OR e.device_id = $2)
         AND ($3::text = '' OR lower(coalesce(p.email, '')) = lower($3) OR lower(coalesce(p.display_name, '')) LIKE '%' || lower($3) || '%')
         AND ($4::text <> 'true' OR e.owner_principal_id IS NULL)
       ORDER BY e.hostname LIMIT $5`,
    [t, typeof q.device_id === 'string' ? q.device_id : '', typeof q.owner === 'string' ? q.owner.slice(0, 200) : '', String(q.unassigned ?? ''), clampLimit(q.limit, 500, 5000)]);
    const items = (rows ?? []).map((r: any) => ({ deviceId: r.device_id, hostname: r.hostname, platform: r.platform, agentStatus: r.agent_status ?? 'no_agent',
      owner: r.owner_principal_id ? { principalId: r.owner_principal_id, displayName: r.display_name, email: r.email, department: r.department } : null,
      reportedOwner: r.primary_owner ?? null }));
    return { items, assigned: items.filter((i: any) => i.owner).length, unassigned: items.filter((i: any) => !i.owner).length,
      assign: 'POST /api/v1/endpoint-management/endpoints/:deviceId/owner {"ownerPrincipalId": "<identity_principal id>"}' };
  }

  // ── Lifecycle and sync ──────────────────────────────────────────────────

  private static lifecycle(f: any): string | null {
    if (!f.has_agent) return null;
    if (f.agent_record_status === 'revoked') return 'DECOMMISSIONED';
    if (!f.heartbeat_at) return 'ENROLL';
    if (f.agent_status === 'offline') return 'OFFLINE';
    if (f.agent_status === 'outdated') return 'UPGRADE_REQUIRED';
    return 'ACTIVE';
  }

  /** Recompute each endpoint's agent lifecycle state from heartbeats; records only. */
  async refreshLifecycle(m: EntityManager, t: string, actor: string) {
    const rows = await fleet(m, t);
    const counts: Record<string, number> = {};
    let changed = 0;
    for (const f of rows.filter((x) => x.has_endpoint)) {
      const state = FleetOpsService.lifecycle(f);
      counts[state ?? 'NO_AGENT'] = (counts[state ?? 'NO_AGENT'] ?? 0) + 1;
      const enrol = !f.has_agent ? null : f.agent_record_status === 'revoked' ? 'revoked' : 'enrolled';
      const res = await m.query(`UPDATE endpoint SET agent_lifecycle_state = $3, enrollment_status = coalesce($4, enrollment_status)
        WHERE tenant_id = $1 AND device_id = $2 AND (agent_lifecycle_state IS DISTINCT FROM $3 OR ($4::text IS NOT NULL AND enrollment_status <> $4))
        RETURNING device_id`, [t, f.device_id, state, enrol]);
      if (returned(res).length) changed++;
    }
    await this.audit.append(m, { tenantId: t, actor, action: 'itops.lifecycle_refreshed', targetType: 'endpoint', targetId: 'fleet', payload: { counts, changed } });
    return { evaluated: rows.filter((x) => x.has_endpoint).length, changed, counts, refreshedAt: new Date().toISOString() };
  }

  /** Make the endpoint inventory agree with the agent fleet (new rows for enrolled agents without one). */
  async sync(m: EntityManager, t: string, actor: string) {
    const created = await m.query(`
      INSERT INTO endpoint (tenant_id, device_id, hostname, platform, enrollment_status, first_seen_at, last_seen_at)
      SELECT a.tenant_id, a.device_id, a.hostname, a.platform, CASE WHEN a.status = 'revoked' THEN 'revoked' ELSE 'enrolled' END,
             a.enrolled_at, coalesce(h.received_at, a.last_heartbeat_at)
        FROM device_agent a
        LEFT JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
       WHERE a.tenant_id = $1 AND NOT EXISTS (SELECT 1 FROM endpoint e WHERE e.tenant_id = a.tenant_id AND e.device_id = a.device_id)
      RETURNING device_id`, [t]);
    const updated = await m.query(`
      UPDATE endpoint e SET hostname = a.hostname, platform = a.platform,
             enrollment_status = CASE WHEN a.status = 'revoked' THEN 'revoked' ELSE 'enrolled' END,
             last_seen_at = greatest(e.last_seen_at, h.received_at)
        FROM device_agent a LEFT JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
       WHERE e.tenant_id = $1 AND a.tenant_id = e.tenant_id AND a.device_id = e.device_id
         AND (e.hostname IS DISTINCT FROM a.hostname OR e.platform IS DISTINCT FROM a.platform
              OR e.enrollment_status IS DISTINCT FROM CASE WHEN a.status = 'revoked' THEN 'revoked' ELSE 'enrolled' END)
      RETURNING e.device_id`, [t]);
    const rowsOf = (r: any) => returned(r);
    const lifecycle = await this.refreshLifecycle(m, t, actor);
    const result = { created: rowsOf(created).map((r: any) => r.device_id), updated: rowsOf(updated).map((r: any) => r.device_id), lifecycle };
    await this.audit.append(m, { tenantId: t, actor, action: 'itops.inventory_synced', targetType: 'endpoint', targetId: 'fleet',
      payload: { created: result.created.length, updated: result.updated.length } });
    return { ...result, source: 'SecurityIQ agent records (device_agent, heartbeats)' };
  }

  // ── Sensor rollout ──────────────────────────────────────────────────────

  async candidates(m: EntityManager, t: string, q: Record<string, unknown> = {}) {
    const rows = await m.query(`
      WITH scan AS (
        SELECT DISTINCT ON (coalesce(lower(h.name), h.address)) coalesce(lower(h.name), h.address) AS candidate_key,
               h.name AS hostname, h.address, 'network_scan' AS source, h.observed_at AS seen_at, h.ports
          FROM network_scan_host h
         WHERE h.tenant_id = $1 AND h.observed_at >= now() - interval '30 days'
           AND (h.device_id IS NULL OR NOT EXISTS (SELECT 1 FROM device_agent a WHERE a.tenant_id = h.tenant_id AND a.device_id = h.device_id))
           AND (h.name IS NULL OR NOT EXISTS (SELECT 1 FROM device_agent a WHERE a.tenant_id = h.tenant_id AND lower(a.hostname) = lower(h.name)))
         ORDER BY coalesce(lower(h.name), h.address), h.observed_at DESC
      ),
      dir AS (
        SELECT e.device_id AS candidate_key, e.hostname, host(e.ip_address) AS address, 'directory' AS source, e.last_seen_at AS seen_at, NULL::jsonb AS ports
          FROM endpoint e
         WHERE e.tenant_id = $1 AND NOT EXISTS (SELECT 1 FROM device_agent a WHERE a.tenant_id = e.tenant_id AND (a.device_id = e.device_id OR lower(a.hostname) = lower(e.hostname)))
      )
      SELECT c.*, r.state AS request_state, r.requested_at, r.attempts
        FROM (SELECT * FROM scan UNION ALL SELECT * FROM dir WHERE NOT EXISTS (SELECT 1 FROM scan s WHERE lower(s.hostname) = lower(dir.hostname))) c
        LEFT JOIN itops_sensor_rollout r ON r.tenant_id = $1 AND r.candidate_key = c.candidate_key
       ORDER BY c.seen_at DESC NULLS LAST LIMIT $2`, [t, clampLimit(q.limit, 500, 5000)]);
    return { items: (rows ?? []).map((r: any) => ({ candidateKey: r.candidate_key, hostname: r.hostname, address: r.address, source: r.source,
      seenAt: iso(r.seen_at), openPorts: (jsonOf<any[]>(r.ports) ?? []).length || null, requestState: r.request_state ?? null })),
      sources: 'Devices the SecurityIQ network scanner saw in the last 30 days, and endpoint inventory rows, that have no enrolled SecurityIQ agent' };
  }

  async prerequisites(m: EntityManager, t: string) {
    const [releases, tokens, key] = await Promise.all([this.agentReleases(m, t), this.activeTokens(m, t), this.commandKeyReady(m, t)]);
    const server = process.env.AGENT_PUBLIC_URL || process.env.SECURITYIQ_PUBLIC_URL || '';
    const checks = [
      { key: 'agent_release', ok: releases.length > 0, detail: releases.length ? `latest agent release ${releases[0].version} (${releases.map((r: any) => r.platform).join(', ')})` : 'no signed agent release published (Agent Fleet, releases)' },
      { key: 'enrolment_token', ok: tokens.length > 0, detail: tokens.length ? `${tokens.length} active fleet enrolment token(s)` : 'no active, unexpired enrolment token (Agent Fleet, enrolment tokens)' },
      { key: 'command_key', ok: key.ready, detail: key.detail },
      { key: 'enrolment_endpoint', ok: !!server, detail: server ? `agents enrol at ${server}` : 'AGENT_PUBLIC_URL is not set; installers need the server URL' },
    ];
    return { ready: checks.every((c) => c.ok), checks };
  }

  async scope(m: EntityManager, t: string) {
    const rows = await m.query(`SELECT * FROM itops_sensor_rollout WHERE tenant_id = $1 ORDER BY requested_at DESC LIMIT 2000`, [t]);
    return { items: (rows ?? []).map((r: any) => this.requestView(r)),
      method: 'Each pilot install is a tracked request for the desktop team or the existing software distribution (GPO, MDM, imaging) with the signed installer and an enrolment token. SecurityIQ has no remote code execution and installs nothing on a device without an agent.' };
  }

  private requestView(r: any) {
    return { candidateKey: r.candidate_key, hostname: r.hostname, address: r.address, source: r.source, method: r.method, state: r.state,
      note: r.note, attempts: r.attempts, requestedBy: r.requested_by, requestedAt: iso(r.requested_at), deadlineAt: iso(r.deadline_at),
      installedDeviceId: r.installed_device_id ?? null, installedAt: iso(r.installed_at) };
  }

  async requestPilot(m: EntityManager, t: string, actor: string, body: Record<string, unknown>) {
    const keys = Array.isArray(body.candidates) ? [...new Set(body.candidates.map(String))] : [];
    if (!keys.length || keys.length > 200) throw new BadRequestException('candidates must list 1-200 candidate keys (GET sensor-rollout/candidates).');
    const method = body.method === 'software_distribution' ? 'software_distribution' : 'ticket';
    const note = typeof body.note === 'string' ? body.note.slice(0, 500) : '';
    const all = new Map((await this.candidates(m, t, { limit: 5000 })).items.map((c: any) => [c.candidateKey, c]));
    const requested = []; const refused = [];
    for (const k of keys) {
      const c: any = all.get(k);
      if (!c) { refused.push({ candidateKey: k, reason: 'not a current candidate (unknown, or it already has an agent)' }); continue; }
      const [row] = (await m.query(`INSERT INTO itops_sensor_rollout (tenant_id, candidate_key, hostname, address, source, method, note, requested_by, deadline_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() + make_interval(days => $9)) ON CONFLICT (tenant_id, candidate_key) DO NOTHING RETURNING *`,
      [t, k, c.hostname, c.address, c.source, method, note, actor, SENSOR_DEADLINE_DAYS])) ?? [];
      if (row) requested.push(this.requestView(row)); else refused.push({ candidateKey: k, reason: 'already requested (use retry for a failed request)' });
    }
    await this.audit.append(m, { tenantId: t, actor, action: 'itops.sensor_pilot_requested', targetType: 'sensor_rollout', targetId: `${requested.length}`,
      payload: { method, candidates: requested.map((r) => r.candidateKey) } });
    return { requested, refused, package: await this.enrolmentPackage(m, t) };
  }

  /** Settle requests: installed when an agent with that hostname or device id enrolled; failed after the deadline. */
  private async settle(m: EntityManager, t: string) {
    await m.query(`UPDATE itops_sensor_rollout r SET state = 'installed', installed_device_id = a.device_id, installed_at = a.enrolled_at
      FROM device_agent a WHERE r.tenant_id = $1 AND a.tenant_id = r.tenant_id AND r.state <> 'installed'
        AND (a.device_id = r.candidate_key OR lower(a.hostname) = lower(r.hostname)) AND a.enrolled_at >= r.requested_at - interval '1 day'`, [t]);
    await m.query(`UPDATE itops_sensor_rollout SET state = 'failed' WHERE tenant_id = $1 AND state = 'requested' AND deadline_at < now()`, [t]);
  }

  async retry(m: EntityManager, t: string, actor: string, key: string) {
    if (!key || key.length > 256) throw new BadRequestException('candidate key required.');
    await this.settle(m, t);
    const [row] = returned(await m.query(`UPDATE itops_sensor_rollout SET state = 'requested', attempts = attempts + 1, requested_by = $3,
      requested_at = now(), deadline_at = now() + make_interval(days => $4) WHERE tenant_id = $1 AND candidate_key = $2 AND state = 'failed' RETURNING *`,
    [t, key, actor, SENSOR_DEADLINE_DAYS])) ?? [];
    if (!row) throw new BadRequestException(`No failed install request for '${key.slice(0, 64)}'; only a failed request can be retried.`);
    await this.audit.append(m, { tenantId: t, actor, action: 'itops.sensor_pilot_retried', targetType: 'sensor_rollout', targetId: key, payload: { attempts: row.attempts } });
    return this.requestView(row);
  }

  async status(m: EntityManager, t: string) {
    await this.settle(m, t);
    const rows = (await m.query(`SELECT * FROM itops_sensor_rollout WHERE tenant_id = $1 ORDER BY requested_at DESC LIMIT 2000`, [t])) ?? [];
    const by = (s: string) => rows.filter((r: any) => r.state === s).length;
    const cand = await this.candidates(m, t, { limit: 5000 });
    return { requested: by('requested'), installed: by('installed'), failed: by('failed'), remainingCandidates: cand.items.filter((c: any) => !c.requestState).length,
      items: rows.map((r: any) => this.requestView(r)),
      automated: 'Detection of a completed install is automatic (the device enrols); the install itself is done by the desktop team or software distribution.' };
  }

  // ── Per-device and cross-module views ───────────────────────────────────

  async configBaselines(m: EntityManager, t: string) {
    const [compliance, baselines, assignments] = await Promise.all([
      this.config.compliance(m, t),
      m.query(`SELECT baseline_key, name, version, created_at, updated_at, jsonb_array_length(CASE WHEN jsonb_typeof(items) = 'array' THEN items ELSE '[]'::jsonb END)::int AS items
        FROM config_baseline WHERE tenant_id = $1 ORDER BY name`, [t]),
      m.query(`SELECT device_group, baseline_key, approved_by, approved_at, approved_version FROM config_assignment WHERE tenant_id = $1 ORDER BY device_group`, [t]),
    ]);
    return { baselines: baselines ?? [], assignments: assignments ?? [], devices: compliance,
      source: 'config module: APPLY_CONFIG_BASELINE results and the agent post-check (compliant only when the agent verified it)' };
  }

  async firewallStatus(m: EntityManager, t: string, q: Record<string, unknown>) {
    const items = await this.firewall.deviceStatus(m, t, typeof q.device === 'string' ? q.device : '');
    return { items, source: 'firewall module: firewall_status events compared with the rollout\'s expected policy hash' };
  }

  async usbHistory(m: EntityManager, t: string, deviceId: string, q: Record<string, unknown>) {
    if (!DEVICE_RE.test(deviceId)) throw new BadRequestException('deviceId is not valid.');
    const rows = await m.query(`SELECT event_key, event_type, occurred_at, severity, response_status, raw_event, metadata -> 'agent' -> 'device' AS device
      FROM security_event WHERE tenant_id = $1 AND device_id = $2 AND event_type = ANY($3::text[])
        AND occurred_at >= now() - make_interval(days => $4::int)
      ORDER BY occurred_at DESC LIMIT $5`, [t, deviceId, USB_TYPES, clampLimit(q.days, 90, 365), clampLimit(q.limit, 500, 5000)]);
    const items = (rows ?? []).map((r: any) => {
      const raw = jsonOf<any>(r.raw_event) ?? {};
      const d = jsonOf<any>(r.device) ?? {};
      return { eventKey: r.event_key, type: r.event_type, at: iso(r.occurred_at), outcome: r.response_status ?? null, severity: r.severity,
        action: raw.action ?? null, reason: raw.reason ?? null, device: { vendorId: d.vendor_id ?? null, productId: d.product_id ?? null,
          serial: d.serial ?? null, deviceClass: d.device_class ?? null, bus: d.bus ?? null, name: d.name ?? null, mountPoint: d.mount_point ?? null } };
    });
    return { deviceId, items, distinctDevices: new Set(items.map((i: any) => `${i.device.vendorId}:${i.device.productId}:${i.device.serial}`)).size,
      source: 'devicecontrol module events: device_connect, device_blocked, device_disconnect' };
  }

  async endpoint360(m: EntityManager, t: string, deviceId: string) {
    if (!DEVICE_RE.test(deviceId)) throw new BadRequestException('deviceId is not valid.');
    const [f] = await fleet(m, t, deviceId);
    if (!f) throw new NotFoundException(`No device '${deviceId}' in this tenant.`);
    const [posture, vulns, assessment, rules, alerts, owner, software, fw, usb, cfg, commands] = await Promise.all([
      byDevice<any>(m, LATEST_POSTURE_SQL, t, deviceId), byDevice<any>(m, VULN_COUNTS_SQL, t, deviceId), byDevice<any>(m, LATEST_ASSESSMENT_SQL, t, deviceId),
      m.query(`SELECT DISTINCT ON (rule_id) rule_id, name, severity, state, evaluated_at FROM rule_result WHERE tenant_id = $1 AND device_id = $2 ORDER BY rule_id, evaluated_at DESC`, [t, deviceId]),
      m.query(`SELECT alert_key, title, severity, status, last_seen_at FROM alert WHERE tenant_id = $1 AND device_id = $2 ORDER BY last_seen_at DESC LIMIT 20`, [t, deviceId]),
      f.owner_principal_id ? m.query(`SELECT id, display_name, email, department FROM identity_principal WHERE tenant_id = $1 AND id = $2`, [t, f.owner_principal_id]) : [],
      this.hygiene.deviceSoftware(m, t, deviceId),
      this.firewall.deviceStatus(m, t, deviceId).catch(() => []),
      this.usbHistory(m, t, deviceId, { limit: 20 }),
      this.config.device(m, t, deviceId).catch(() => null),
      m.query(`SELECT id, type, status, issued_at, finished_at FROM agent_command WHERE tenant_id = $1 AND device_id = $2 ORDER BY issued_at DESC LIMIT 20`, [t, deviceId]),
    ]);
    const p = posture.get(deviceId);
    const pass = (rules ?? []).filter((r: any) => r.state === 'pass').length;
    const fail = (rules ?? []).filter((r: any) => r.state === 'fail');
    const a = jsonOf<any>(assessment.get(deviceId)?.raw_event);
    return {
      deviceId, hostname: f.hostname, platform: f.platform, osVersion: f.os_version ?? null,
      agent: agentView(f), hardware: hardwareView(p), encryption: encryptionState(p),
      owner: owner?.[0] ? { principalId: owner[0].id, displayName: owner[0].display_name, email: owner[0].email, department: owner[0].department } : null,
      posture: { score: pass + fail.length ? Math.round((pass / (pass + fail.length)) * 100) : null, pass, fail: fail.length,
        failing: fail.slice(0, 20).map((r: any) => ({ ruleId: r.rule_id, name: r.name, severity: r.severity })) },
      patches: a ? { assessedAt: a.assessed_at ?? null, missing: Number(a.missing_total) || 0, bySeverity: a.by_severity ?? {}, rebootPending: !!a.reboot_pending } : null,
      software: { reported: software.reported, count: software.items.length,
        eol: software.items.filter((s: any) => s.lifecycle.status === 'eol').length,
        unauthorized: software.items.filter((s: any) => s.policy.verdict === 'unauthorized').length },
      vulnerabilities: vulns.get(deviceId) ?? { open: 0, critical: 0, high: 0, kev: 0 },
      alerts: alerts ?? [],
      users: { loggedIn: table(p?.logged_in_users)?.rows ?? [], localAdmins: table(p?.local_admins)?.rows ?? [] },
      firewall: Array.isArray(fw) ? fw[0] ?? null : null,
      configuration: cfg,
      usb: { recent: usb.items.slice(0, 10), distinctDevices: usb.distinctDevices },
      recentCommands: (commands ?? []).map((c: any) => ({ ...c, issued_at: iso(c.issued_at), finished_at: iso(c.finished_at) })),
      identity: { confidence: f.identity_confidence !== null && f.identity_confidence !== undefined ? Number(f.identity_confidence) : null, band: f.confidence_band ?? null },
    };
  }

  // ── Coverage ────────────────────────────────────────────────────────────

  /** Estate vs enrolled agents vs each module reporting healthy. */
  async reportingCoverage(m: EntityManager, t: string) {
    const rows = await fleet(m, t);
    const [[scan]] = await Promise.all([m.query(`SELECT count(DISTINCT h.address)::int AS n FROM network_scan_host h WHERE h.tenant_id = $1
      AND h.observed_at >= now() - interval '30 days'
      AND (h.device_id IS NULL OR NOT EXISTS (SELECT 1 FROM device_agent a WHERE a.tenant_id = h.tenant_id AND a.device_id = h.device_id))`, [t])]);
    const agents = rows.filter((f) => f.has_agent && f.agent_record_status !== 'revoked');
    const estate = rows.length + Number(scan?.n ?? 0);
    const modules = new Map<string, { healthy: number; degraded: number; other: number }>();
    for (const f of agents) {
      for (const mod of agentView(f).modules) {
        const c = modules.get(mod.module) ?? { healthy: 0, degraded: 0, other: 0 };
        if (mod.state === 'healthy') c.healthy++; else if (mod.state === 'degraded') c.degraded++; else c.other++;
        modules.set(mod.module, c);
      }
    }
    const pct = (n: number) => (estate ? Math.round((n / estate) * 100) : null);
    return {
      estate, inventoryDevices: rows.length, scannerOnlyDevices: Number(scan?.n ?? 0), enrolled: agents.length, enrolledPct: pct(agents.length),
      online: agents.filter((f) => f.online).length,
      modules: [...modules.entries()].map(([module, c]) => ({ module, ...c, healthyPct: pct(c.healthy) })).sort((a, b) => a.module.localeCompare(b.module)),
      gaps: rows.filter((f) => !f.has_agent).slice(0, 200).map((f) => ({ deviceId: f.device_id, hostname: f.hostname, reason: 'no SecurityIQ agent' })),
    };
  }

  /** The incumbent-to-SecurityIQ map, with live module coverage per function. */
  async integrationsCoverage(m: EntityManager, t: string) {
    const live = await this.reportingCoverage(m, t);
    const byModule = new Map(live.modules.map((x) => [x.module, x]));
    const items = CAPABILITY_MAP.map((c) => ({
      ...c, live: c.agentModules.map((mod) => ({ module: mod, healthy: byModule.get(mod)?.healthy ?? 0, of: live.enrolled })),
    }));
    return { generatedAt: new Date().toISOString(), enrolled: live.enrolled, estate: live.estate, summary: coverageSummary(), items,
      note: 'Compares the incumbent commercial tools with SecurityIQ\'s own agent modules; gaps are listed as gaps.' };
  }
}

import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { checkGlob } from './glob';
import {
  INVENTORY_SQL, LATEST_ASSESSMENT_SQL, LATEST_POSTURE_SQL, VULN_COUNTS_SQL, agentView, byDevice, clampLimit,
  encryptionState, fleet, hardwareView, iso, jsonOf, softwareRows, table, returned } from './itops-sql';
import { EolProduct, lifecycleOf, parseEolDocument } from './lifecycle';
import { SoftwarePolicyRow, UNAUTHORIZED_BASELINE, baselineCategory, verdictFor } from './software-policy';

const MAX_EOL_BYTES = 5 * 1024 * 1024;
const BUNDLE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
/** A device whose agent has not reported for this long is stale in hygiene views. */
const STALE_DAYS = 7;

/**
 * IT hygiene (decision 15): assets, software, users, lifecycle and software
 * control, all from the SecurityIQ agent's records (posture snapshots,
 * software inventory snapshots, heartbeats). Nothing here changes a device.
 */
@Injectable()
export class HygieneService {
  constructor(private readonly audit: AuditService) {}

  // ── Shared readers ──────────────────────────────────────────────────────

  async eolProducts(m: EntityManager, t: string): Promise<EolProduct[]> {
    const rows = await m.query(`SELECT product_key, name, match_names, cycles FROM itops_eol_product WHERE tenant_id = $1 ORDER BY product_key`, [t]);
    return (rows ?? []).map((r: any) => ({ key: r.product_key, name: r.name, match: r.match_names ?? [], cycles: jsonOf(r.cycles) ?? [] }));
  }

  async activePolicies(m: EntityManager, t: string): Promise<SoftwarePolicyRow[]> {
    return (await m.query(`SELECT id, name_glob, publisher_glob, verdict FROM itops_software_policy WHERE tenant_id = $1 AND active`, [t])) ?? [];
  }

  /** One device's software with lifecycle and policy verdicts. */
  async deviceSoftware(m: EntityManager, t: string, deviceId: string) {
    const [inv] = (await m.query(INVENTORY_SQL, [t, deviceId])) ?? [];
    const [products, policies] = await Promise.all([this.eolProducts(m, t), this.activePolicies(m, t)]);
    if (!inv) {
      return { deviceId, reported: false, reason: 'No software inventory from the SecurityIQ agent yet (inventory_snapshot).', items: [] };
    }
    const items = softwareRows(inv).map((r) => ({
      ...r, lifecycle: lifecycleOf(r.name, r.version, products), policy: verdictFor(r.name, r.publisher, policies),
    })).sort((a, b) => a.name.localeCompare(b.name));
    return {
      deviceId, reported: true, collectedAt: iso(inv.collected_at), complete: inv.complete !== false,
      os: jsonOf(inv.os) ?? {}, count: items.length, items,
    };
  }

  // ── Assets ──────────────────────────────────────────────────────────────

  async assets(m: EntityManager, t: string, q: Record<string, unknown>) {
    const [rows, posture, vulns, inv] = await Promise.all([
      fleet(m, t), byDevice<any>(m, LATEST_POSTURE_SQL, t), byDevice<any>(m, VULN_COUNTS_SQL, t), byDevice<any>(m, INVENTORY_SQL, t),
    ]);
    const search = typeof q.q === 'string' ? q.q.toLowerCase() : '';
    const platform = typeof q.platform === 'string' ? q.platform : '';
    const items = rows
      .filter((f) => !search || `${f.hostname ?? ''} ${f.device_id}`.toLowerCase().includes(search))
      .filter((f) => !platform || f.platform === platform)
      .slice(0, clampLimit(q.limit, 500, 5000))
      .map((f) => this.assetRow(f, posture.get(f.device_id), vulns.get(f.device_id), inv.get(f.device_id)));
    return { total: rows.length, items, source: 'SecurityIQ agent: device_agent, heartbeats, posture snapshots (hardware, system_info), software inventory, vulnerability findings' };
  }

  private assetRow(f: any, posture: any, vulns: any, inv: any) {
    return {
      deviceId: f.device_id, hostname: f.hostname, platform: f.platform, osVersion: f.os_version ?? null,
      deviceClass: f.device_class ?? null, hasAgent: !!f.has_agent,
      agent: agentView(f), hardware: hardwareView(posture), encryption: encryptionState(posture),
      softwareCount: inv ? softwareRows(inv).length : null,
      risk: {
        identityConfidence: f.identity_confidence !== null && f.identity_confidence !== undefined ? Number(f.identity_confidence) : null,
        band: f.confidence_band ?? null, openVulnerabilities: vulns?.open ?? 0, critical: vulns?.critical ?? 0,
        high: vulns?.high ?? 0, kev: vulns?.kev ?? 0,
      },
      ownerPrincipalId: f.owner_principal_id ?? null, lastSeenAt: iso(f.last_seen_at),
    };
  }

  async asset(m: EntityManager, t: string, deviceId: string) {
    const [f] = await fleet(m, t, deviceId);
    if (!f) throw new NotFoundException(`No device '${deviceId}' in this tenant.`);
    const [posture, vulns, inv, assessment] = await Promise.all([
      byDevice<any>(m, LATEST_POSTURE_SQL, t, deviceId), byDevice<any>(m, VULN_COUNTS_SQL, t, deviceId),
      byDevice<any>(m, INVENTORY_SQL, t, deviceId), byDevice<any>(m, LATEST_ASSESSMENT_SQL, t, deviceId),
    ]);
    const p = posture.get(deviceId);
    const software = await this.deviceSoftware(m, t, deviceId);
    const a = jsonOf<any>(assessment.get(deviceId)?.raw_event);
    return {
      ...this.assetRow(f, p, vulns.get(deviceId), inv.get(deviceId)),
      users: {
        loggedIn: table(p?.logged_in_users)?.rows ?? [],
        localAdmins: table(p?.local_admins)?.rows ?? [],
      },
      patches: a ? { assessedAt: a.assessed_at ?? null, missing: a.missing_total ?? 0, bySeverity: a.by_severity ?? {}, rebootPending: !!a.reboot_pending } : null,
      software: {
        reported: software.reported, count: software.items.length,
        eol: software.items.filter((s) => s.lifecycle.status === 'eol').length,
        eolSoon: software.items.filter((s) => s.lifecycle.status === 'eol_soon').length,
        unauthorized: software.items.filter((s) => s.policy.verdict === 'unauthorized').length,
        items: software.items,
      },
    };
  }

  // ── Software ────────────────────────────────────────────────────────────

  async software(m: EntityManager, t: string, q: Record<string, unknown>) {
    const rows = await m.query(`
      SELECT r ->> 'name' AS name, coalesce(r ->> 'version', '') AS version, coalesce(r ->> 'publisher', '') AS publisher,
             r ->> 'source' AS source, count(DISTINCT i.device_id)::int AS devices
        FROM vuln_device_inventory i, jsonb_array_elements(CASE WHEN jsonb_typeof(i.rows) = 'array' THEN i.rows ELSE '[]'::jsonb END) r
       WHERE i.tenant_id = $1 AND r ->> 'name' IS NOT NULL AND coalesce(r ->> 'source', '') <> 'windows_kb'
         AND ($2::text = '' OR lower(r ->> 'name') LIKE '%' || lower($2::text) || '%')
       GROUP BY 1, 2, 3, 4
       ORDER BY devices DESC, name, version
       LIMIT $3`, [t, typeof q.q === 'string' ? q.q.slice(0, 100) : '', clampLimit(q.limit, 1000, 5000)]);
    const [products, policies, [{ n }]] = await Promise.all([
      this.eolProducts(m, t), this.activePolicies(m, t),
      m.query(`SELECT count(*)::int AS n FROM vuln_device_inventory WHERE tenant_id = $1`, [t]),
    ]);
    const items = (rows ?? []).map((r: any) => ({
      ...r, lifecycle: lifecycleOf(r.name, r.version, products), policy: verdictFor(r.name, r.publisher, policies),
    }));
    const status = typeof q.status === 'string' ? q.status : '';
    return {
      devicesReporting: n,
      items: status ? items.filter((i: any) => i.lifecycle.status === status || i.policy.verdict === status) : items,
      source: 'SecurityIQ agent software inventory (inventory_snapshot), grouped by product, version and publisher',
    };
  }

  // ── Users ───────────────────────────────────────────────────────────────

  async users(m: EntityManager, t: string, q: Record<string, unknown>) {
    const kind = q.kind === 'logged_in' || q.kind === 'local_admin' ? q.kind : '';
    const [rows, posture] = await Promise.all([fleet(m, t), byDevice<any>(m, LATEST_POSTURE_SQL, t)]);
    const host = new Map(rows.map((f) => [f.device_id, f.hostname]));
    const items: any[] = [];
    let devicesReporting = 0;
    for (const [deviceId, p] of posture) {
      devicesReporting++;
      const base = { deviceId, hostname: host.get(deviceId) ?? null, collectedAt: iso(p.collected_at) };
      if (kind !== 'local_admin') {
        for (const r of table(p.logged_in_users)?.rows ?? []) {
          items.push({ ...base, kind: 'logged_in', user: String(r.user ?? r.username ?? ''), session: r.type ?? r.tty ?? null, remoteHost: r.remote_host || null, since: r.login_time ?? null });
        }
      }
      if (kind !== 'logged_in') {
        for (const r of table(p.local_admins)?.rows ?? []) {
          items.push({ ...base, kind: 'local_admin', user: String(r.username ?? ''), source: r.source ?? null });
        }
      }
    }
    const admins = new Map<string, number>();
    for (const i of items) if (i.kind === 'local_admin') admins.set(i.user, (admins.get(i.user) ?? 0) + 1);
    return {
      devicesReporting, items: items.slice(0, clampLimit(q.limit, 2000, 20000)),
      localAdminAccounts: [...admins.entries()].map(([user, devices]) => ({ user, devices })).sort((a, b) => b.devices - a.devices),
      source: 'SecurityIQ agent posture snapshot tables logged_in_users and local_admins (latest per device)',
    };
  }

  // ── Overview and assessment ─────────────────────────────────────────────

  async summary(m: EntityManager, t: string) {
    const [rows, posture, assessments, products, policies] = await Promise.all([
      fleet(m, t), byDevice<any>(m, LATEST_POSTURE_SQL, t), byDevice<any>(m, LATEST_ASSESSMENT_SQL, t),
      this.eolProducts(m, t), this.activePolicies(m, t),
    ]);
    const inventories = (await m.query(INVENTORY_SQL, [t, null])) ?? [];
    const now = Date.now();
    const agents = rows.filter((f) => f.has_agent);
    let eol = 0; let eolSoon = 0; let unauthorized = 0; let eolDevices = 0; let unauthorizedDevices = 0;
    const violations: any[] = [];
    for (const inv of inventories) {
      let dEol = 0; let dBad = 0;
      for (const s of softwareRows(inv)) {
        const lc = lifecycleOf(s.name, s.version, products);
        if (lc.status === 'eol') { eol++; dEol++; }
        if (lc.status === 'eol_soon') eolSoon++;
        const v = verdictFor(s.name, s.publisher, policies);
        if (v.verdict === 'unauthorized') {
          unauthorized++; dBad++;
          if (violations.length < 500) violations.push({ deviceId: inv.device_id, hostname: inv.hostname, name: s.name, version: s.version, policyId: v.policyId });
        }
      }
      if (dEol) eolDevices++;
      if (dBad) unauthorizedDevices++;
    }
    let localAdmins = 0; let hardwareKnown = 0; let encryptionOff = 0;
    for (const p of posture.values()) {
      localAdmins += table(p.local_admins)?.rows.length ?? 0;
      if (table(p.hardware)?.rows.length) hardwareKnown++;
      if (encryptionState(p) === 'off') encryptionOff++;
    }
    let pendingPatches = 0; let devicesNeedingPatches = 0; let criticalPatches = 0;
    for (const a of assessments.values()) {
      const raw = jsonOf<any>(a.raw_event) ?? {};
      const missing = Number(raw.missing_total) || 0;
      pendingPatches += missing;
      if (missing) devicesNeedingPatches++;
      criticalPatches += Number(raw.by_severity?.critical) || 0;
    }
    return {
      generatedAt: new Date().toISOString(),
      devices: rows.length,
      withAgent: agents.length,
      reporting: agents.filter((f) => f.online).length,
      stale: agents.filter((f) => !f.heartbeat_at || now - new Date(f.heartbeat_at).getTime() > STALE_DAYS * 86_400_000).length,
      withoutAgent: rows.filter((f) => !f.has_agent).length,
      postureReporting: posture.size,
      hardwareKnown, encryptionOff, localAdminEntries: localAdmins,
      softwareInventories: inventories.length,
      eolInstalls: eol, eolSoonInstalls: eolSoon, devicesWithEol: eolDevices,
      unauthorizedInstalls: unauthorized, devicesWithUnauthorized: unauthorizedDevices,
      patchAssessments: assessments.size, pendingPatches, devicesNeedingPatches, criticalPatches,
      lifecycleProducts: products.length, activePolicies: policies.length,
      violations,
    };
  }

  async overview(m: EntityManager, t: string) {
    const s = await this.summary(m, t);
    const [last] = (await m.query(`SELECT run_by, run_at FROM itops_assessment WHERE tenant_id = $1 ORDER BY run_at DESC LIMIT 1`, [t])) ?? [];
    const { violations, ...kpis } = s;
    return { ...kpis, lastAssessment: last ? { runBy: last.run_by, runAt: iso(last.run_at) } : null };
  }

  async assess(m: EntityManager, t: string, actor: string) {
    const s = await this.summary(m, t);
    const [row] = await m.query(`INSERT INTO itops_assessment (tenant_id, run_by, summary) VALUES ($1, $2, $3::jsonb) RETURNING id, run_at`,
      [t, actor, JSON.stringify(s)]);
    await this.audit.append(m, {
      tenantId: t, actor, action: 'itops.hygiene_assessed', targetType: 'itops_assessment', targetId: row.id,
      payload: { devices: s.devices, eol: s.eolInstalls, unauthorized: s.unauthorizedInstalls, pendingPatches: s.pendingPatches },
    });
    return { id: row.id, runAt: iso(row.run_at), ...s };
  }

  // ── Lifecycle ───────────────────────────────────────────────────────────

  async lifecycle(m: EntityManager, t: string) {
    const [products, syncs] = await Promise.all([
      this.eolProducts(m, t),
      m.query(`SELECT id, source, status, version, document_sha256, products, error, started_by, started_at, finished_at
                 FROM itops_eol_sync WHERE tenant_id = $1 ORDER BY started_at DESC LIMIT 20`, [t]),
    ]);
    const last = (syncs ?? []).find((s: any) => s.status === 'succeeded') ?? null;
    const ageDays = last ? (Date.now() - new Date(last.finished_at ?? last.started_at).getTime()) / 86_400_000 : null;
    return {
      status: !last ? 'missing' : ageDays! > 90 ? 'stale' : 'fresh',
      lastSync: last ? { ...last, startedAt: iso(last.started_at), finishedAt: iso(last.finished_at) } : null,
      history: syncs ?? [],
      products: products.map((p) => ({ key: p.key, name: p.name, match: p.match, cycles: p.cycles })),
      sources: {
        document: 'POST lifecycle/sync {"document": {...securityiq.eol/v1}}',
        bundle: process.env.ITOPS_EOL_BUNDLE_DIR ? 'POST lifecycle/sync {"bundle": "<name>"} (file <name>.json with <name>.json.sha256)' : 'not configured (ITOPS_EOL_BUNDLE_DIR)',
        feed: process.env.ITOPS_EOL_FEED_URL ? 'POST lifecycle/sync {"feed": true}' : 'not configured (ITOPS_EOL_FEED_URL); no internet call is made',
      },
    };
  }

  /** Import end-of-life data: an inline document, a bundle file, or the configured feed. */
  async syncLifecycle(m: EntityManager, t: string, actor: string, body: Record<string, unknown>) {
    let raw: unknown;
    let source: string;
    let sha: string;
    if (body.document !== undefined) {
      const text = JSON.stringify(body.document);
      if (Buffer.byteLength(text) > MAX_EOL_BYTES) throw new BadRequestException('The document exceeds 5 MiB.');
      raw = body.document; source = 'document'; sha = createHash('sha256').update(text).digest('hex');
    } else if (typeof body.bundle === 'string') {
      const dir = process.env.ITOPS_EOL_BUNDLE_DIR;
      if (!dir) throw new BadRequestException('No bundle directory is configured (ITOPS_EOL_BUNDLE_DIR).');
      if (!BUNDLE_RE.test(body.bundle)) throw new BadRequestException('bundle must be a file name of [A-Za-z0-9._-], without a path.');
      const file = join(dir, `${body.bundle}.json`);
      if (!existsSync(file) || !existsSync(`${file}.sha256`)) throw new BadRequestException(`Bundle '${body.bundle}' (with its .sha256) was not found.`);
      if (statSync(file).size > MAX_EOL_BYTES) throw new BadRequestException('The bundle exceeds 5 MiB.');
      const bytes = readFileSync(file);
      sha = createHash('sha256').update(bytes).digest('hex');
      const want = readFileSync(`${file}.sha256`, 'utf8').trim().split(/\s+/)[0]?.toLowerCase();
      if (want !== sha) {
        const error = 'SHA-256 does not match the .sha256 file; bundle refused, nothing was imported';
        const id = await this.recordSync(m, t, actor, `bundle: ${body.bundle}`, 'failed', null, sha, 0, error);
        return { id, status: 'failed', source: `bundle: ${body.bundle}`, error };
      }
      try { raw = JSON.parse(bytes.toString('utf8')); } catch { raw = null; }
      source = `bundle: ${body.bundle}`;
    } else if (body.feed === true) {
      const url = process.env.ITOPS_EOL_FEED_URL;
      if (!url) throw new BadRequestException('No feed is configured (ITOPS_EOL_FEED_URL).');
      if (!/^https:\/\//.test(url)) throw new BadRequestException('ITOPS_EOL_FEED_URL must be https.');
      const res = await fetch(url, { signal: AbortSignal.timeout(30_000), redirect: 'error' });
      const bytes = Buffer.from(await res.arrayBuffer());
      if (!res.ok || bytes.length > MAX_EOL_BYTES) {
        const error = `feed answered HTTP ${res.status}${bytes.length > MAX_EOL_BYTES ? ' and exceeded 5 MiB' : ''}; nothing was imported`;
        const id = await this.recordSync(m, t, actor, 'feed', 'failed', null, null, 0, error);
        return { id, status: 'failed', source: 'feed', error };
      }
      sha = createHash('sha256').update(bytes).digest('hex');
      try { raw = JSON.parse(bytes.toString('utf8')); } catch { raw = null; }
      source = 'feed';
    } else {
      throw new BadRequestException('Send {"document": {...}}, {"bundle": "<name>"} or {"feed": true}.');
    }
    const doc = parseEolDocument(raw);
    if (typeof doc === 'string') {
      // Recorded (and answered, not thrown) so the refusal stays in the sync history;
      // the products imported before are kept unchanged.
      const id = await this.recordSync(m, t, actor, source, 'failed', null, sha, 0, doc);
      return { id, status: 'failed', source, error: `document refused: ${doc}`, sha256: sha };
    }
    // Replace the tenant's products with the document's (one transaction).
    await m.query(`DELETE FROM itops_eol_product WHERE tenant_id = $1`, [t]);
    for (const p of doc.products) {
      await m.query(`INSERT INTO itops_eol_product (tenant_id, product_key, name, match_names, cycles, source) VALUES ($1, $2, $3, $4, $5::jsonb, $6)`,
        [t, p.key, p.name, p.match, JSON.stringify(p.cycles), `${source} ${doc.version}`]);
    }
    const id = await this.recordSync(m, t, actor, source, 'succeeded', doc.version, sha, doc.products.length, null);
    await this.audit.append(m, {
      tenantId: t, actor, action: 'itops.lifecycle_synced', targetType: 'itops_eol_sync', targetId: id,
      payload: { source, version: doc.version, products: doc.products.length, sha256: sha },
    });
    return { id, status: 'succeeded', source, version: doc.version, products: doc.products.length, sha256: sha };
  }

  private async recordSync(m: EntityManager, t: string, actor: string, source: string, status: string, version: string | null,
    sha: string | null, products: number, error: string | null): Promise<string> {
    const [r] = await m.query(`INSERT INTO itops_eol_sync (tenant_id, source, status, version, document_sha256, products, error, started_by, finished_at)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now()) RETURNING id`, [t, source.slice(0, 200), status, version, sha, products, error?.slice(0, 500) ?? null, actor]);
    return r.id;
  }

  // ── Software control ────────────────────────────────────────────────────

  async policies(m: EntityManager, t: string, q: Record<string, unknown>) {
    const rows = await m.query(`SELECT * FROM itops_software_policy WHERE tenant_id = $1 AND ($2::boolean OR active)
      ORDER BY active DESC, created_at DESC LIMIT 1000`, [t, q.include_inactive === 'true']);
    const s = await this.summary(m, t);
    return { items: rows ?? [], violations: s.violations, baseline: UNAUTHORIZED_BASELINE,
      enforcement: 'Verdicts flag installed software from the agent inventory. To block on the device, put the names in the software policy section deny list (Agent Fleet policies); the agent then also refuses to install them.' };
  }

  async createPolicy(m: EntityManager, t: string, actor: string, body: Record<string, unknown>) {
    const err = checkGlob(body.name);
    if (err) throw new BadRequestException(`name: ${err}`);
    if (body.publisher !== undefined && body.publisher !== null && body.publisher !== '') {
      const pe = checkGlob(body.publisher);
      if (pe) throw new BadRequestException(`publisher: ${pe}`);
    }
    if (body.verdict !== 'approved' && body.verdict !== 'unauthorized') throw new BadRequestException('verdict must be approved or unauthorized.');
    const reason = typeof body.reason === 'string' ? body.reason.slice(0, 500) : '';
    const row = await this.insertPolicy(m, t, actor, String(body.name), (body.publisher as string) || null, body.verdict, reason, 'manual');
    if (!row) throw new BadRequestException(`An active ${body.verdict} policy for '${String(body.name)}' already exists.`);
    return row;
  }

  private async insertPolicy(m: EntityManager, t: string, actor: string, name: string, publisher: string | null, verdict: string, reason: string, origin: string) {
    const [row] = (await m.query(`INSERT INTO itops_software_policy (tenant_id, name_glob, publisher_glob, verdict, reason, origin, created_by)
      VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING RETURNING *`, [t, name, publisher, verdict, reason, origin, actor])) ?? [];
    if (row) {
      await this.audit.append(m, { tenantId: t, actor, action: 'itops.software_policy_declared', targetType: 'itops_software_policy', targetId: row.id,
        payload: { name, publisher, verdict, origin } });
    }
    return row ?? null;
  }

  async deactivatePolicy(m: EntityManager, t: string, actor: string, id: string) {
    if (!/^[0-9a-f-]{36}$/i.test(id)) throw new BadRequestException('id must be a policy id.');
    const [row] = returned(await m.query(`UPDATE itops_software_policy SET active = false, deactivated_by = $3, deactivated_at = now()
      WHERE tenant_id = $1 AND id = $2 AND active RETURNING *`, [t, id, actor])) ?? [];
    if (!row) throw new NotFoundException(`No active software policy '${id}'.`);
    await this.audit.append(m, { tenantId: t, actor, action: 'itops.software_policy_deactivated', targetType: 'itops_software_policy', targetId: id, payload: {} });
    return row;
  }

  /** Apply the built-in unauthorized-software baseline (all categories, or the listed ones). */
  async applyBaseline(m: EntityManager, t: string, actor: string, body: Record<string, unknown>) {
    const ids = Array.isArray(body.categories) && body.categories.length ? body.categories.map(String) : UNAUTHORIZED_BASELINE.map((c) => c.id);
    const unknown = ids.filter((id) => !baselineCategory(id));
    if (unknown.length) throw new BadRequestException(`Unknown baseline categories: ${unknown.slice(0, 5).join(', ')}. Available: ${UNAUTHORIZED_BASELINE.map((c) => c.id).join(', ')}.`);
    const added: any[] = [];
    let existing = 0;
    for (const id of ids) {
      const c = baselineCategory(id)!;
      for (const g of c.globs) {
        const row = await this.insertPolicy(m, t, actor, g, null, 'unauthorized', `${c.label} (${c.controls.join(', ')})`, `baseline:${c.id}`);
        if (row) added.push(row); else existing++;
      }
    }
    return { categories: ids, added: added.length, alreadyActive: existing, items: added };
  }
}

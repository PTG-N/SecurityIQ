/**
 * The matcher: device inventory (+ the latest Windows Update assessment)
 * against the imported feeds, and the finding lifecycle.
 *
 * Runs per device in a tenant-bound transaction (forced RLS). A device is
 * (re)matched when its inventory snapshot changed, the feeds were updated
 * (a newer successful import), or a newer `patch_status` arrived.
 *
 * Finding states: `open`; `fixed` only with evidence from a later
 * inventory or assessment (lifecycle.ts); `accepted` by a person with a
 * reason (optionally until a date, after which it is open again). A fixed
 * finding that matches again is reopened (`reopened_at`).
 */
import { DataSource, EntityManager } from 'typeorm';
import { cvss3BaseScore, severityOfLabel, severityOfScore, Severity } from '../feeds/cvss';
import { appProducts, CpeCriterion, matchApps } from './apps';
import { decideFixed } from './lifecycle';
import { ecosystemsFor, linuxComponents, matchLinux, OsvAffected } from './linux';
import { DeviceInventory, Match } from './types';
import { matchWindows, missingKbs, MsrcFix, PatchAssessment, windowsBuild } from './windows';

export interface MatchSummary {
  deviceId: string;
  matched: number;
  opened: number;
  reopened: number;
  fixed: number;
  unmatched: number;
}

export async function bindTenant(m: EntityManager, tenantId: string) {
  await m.query('SELECT set_config($1, $2, true)', ['app.tenant_id', tenantId]);
}

export async function feedGeneration(q: DataSource | EntityManager): Promise<number> {
  const [r] = await q.query(`SELECT coalesce(max(id), 0) AS g FROM vuln_feed_import WHERE status = 'succeeded'`);
  return Number(r?.g ?? 0);
}

export async function latestAssessment(m: EntityManager, tenantId: string, deviceId: string): Promise<{ assessment: PatchAssessment | null; latestAt: Date | null }> {
  const [latest] = await m.query(
    `SELECT max(occurred_at) AS at FROM security_event WHERE tenant_id = $1 AND device_id = $2 AND event_type = 'patch_status'`, [tenantId, deviceId]);
  const [row] = await m.query(
    `SELECT raw_event, occurred_at FROM security_event
      WHERE tenant_id = $1 AND device_id = $2 AND event_type = 'patch_status' AND raw_event ->> 'kind' = 'assessment'
      ORDER BY occurred_at DESC LIMIT 1`, [tenantId, deviceId]);
  const latestAt = latest?.at ? new Date(latest.at) : null;
  if (!row) return { assessment: null, latestAt };
  const raw = row.raw_event ?? {};
  return {
    latestAt,
    assessment: {
      assessedAt: typeof raw.assessed_at === 'string' && !Number.isNaN(Date.parse(raw.assessed_at)) ? new Date(raw.assessed_at).toISOString() : new Date(row.occurred_at).toISOString(),
      provider: typeof raw.provider === 'string' ? raw.provider : null,
      updates: Array.isArray(raw.updates) ? raw.updates.filter((u: any) => u && typeof u.id === 'string') : [],
      truncated: raw.truncated === true,
    },
  };
}

function toInventory(r: any): DeviceInventory {
  return {
    deviceId: r.device_id, hostname: r.hostname, snapshotId: r.snapshot_id, collectedAt: new Date(r.collected_at).toISOString(),
    complete: r.complete !== false, os: r.os ?? {}, rows: Array.isArray(r.rows) ? r.rows : [],
  };
}

export interface Resolved {
  severity: Severity;
  cvss_score: number | null;
  cvss_version: string | null;
  cvss_vector: string | null;
}

/** NVD CVSS v3.x, else NVD v4.0, else the advisory's own CVSS, else its rating, else unknown. */
export function resolveSeverity(match: Match, cve: any | undefined): Resolved {
  if (cve?.cvss_v3_score != null) {
    return { severity: severityOfScore(Number(cve.cvss_v3_score)), cvss_score: Number(cve.cvss_v3_score), cvss_version: String(cve.cvss_v3_vector ?? '').match(/^CVSS:(3\.\d)/)?.[1] ?? '3.x', cvss_vector: cve.cvss_v3_vector };
  }
  if (cve?.cvss_v4_score != null) {
    return { severity: severityOfScore(Number(cve.cvss_v4_score)), cvss_score: Number(cve.cvss_v4_score), cvss_version: '4.0', cvss_vector: cve.cvss_v4_vector };
  }
  const h = match.hint;
  const score = h.cvss3Score ?? (h.cvss3Vector ? cvss3BaseScore(h.cvss3Vector) : null);
  if (score != null && Number.isFinite(score)) {
    return { severity: severityOfScore(score), cvss_score: score, cvss_version: String(h.cvss3Vector ?? '').match(/^CVSS:(3\.\d)/)?.[1] ?? '3.x', cvss_vector: h.cvss3Vector ?? null };
  }
  return { severity: severityOfLabel(h.label), cvss_score: null, cvss_version: null, cvss_vector: h.cvss4Vector ?? null };
}

export class VulnMatcher {
  constructor(private readonly ds: DataSource, private readonly log: (msg: string) => void = () => undefined) {}

  /** Candidate feed rows for one device, then the matches. */
  async computeMatches(m: EntityManager, inv: DeviceInventory, assessment: PatchAssessment | null): Promise<Match[]> {
    const out: Match[] = [];
    const sel = ecosystemsFor(inv.os);
    if (sel && inv.os.platform === 'linux') {
      const names = [...new Set(linuxComponents(inv, sel.format).flatMap((c) => [c.label, ...inv.rows.filter((r) => r.source === sel.format).map((r) => r.source_name || r.name)]))];
      if (names.length) {
        const rows: OsvAffected[] = await m.query(
          `SELECT osv_id, ecosystem, package, introduced, fixed, last_affected, versions, cve_ids, summary, severity_label,
                  cvss_v3_vector, cvss_v3_score, cvss_v4_vector
             FROM vuln_osv_affected
            WHERE package = ANY($1::text[]) AND (ecosystem = ANY($2::text[]) OR ecosystem LIKE ANY($3::text[]))`,
          [names, sel.exact, sel.prefixes.map((p) => `${p.replace(/[%_\\]/g, '\\$&')}%`)]);
        out.push(...matchLinux(inv, rows));
      }
    }
    const w = windowsBuild(inv.os);
    if (w) {
      const kbs = [...missingKbs(assessment).keys()];
      const fixes: MsrcFix[] = await m.query(
        `SELECT release_id, cve_id, title, product_id, product_name, kb, fixed_build, severity, cvss_score, cvss_vector
           FROM vuln_msrc_fix WHERE fixed_build LIKE $1 OR kb = ANY($2::text[])`, [`10.0.${w.build}.%`, kbs]);
      out.push(...matchWindows(inv, fixes, assessment));
    }
    const products = appProducts(inv);
    if (products.length) {
      const crit: CpeCriterion[] = await m.query(
        `SELECT cve_id, vendor, product, version, update_field, target_sw, start_including, start_excluding, end_including, end_excluding
           FROM vuln_cpe_match WHERE product = ANY($1::text[])`, [products]);
      out.push(...matchApps(inv, crit));
    }
    return out;
  }

  /** Match one device and apply the lifecycle. The caller binds the tenant. */
  async matchDevice(m: EntityManager, tenantId: string, deviceId: string, generation: number, now = new Date()): Promise<MatchSummary | null> {
    const [invRow] = await m.query(
      `SELECT * FROM vuln_device_inventory WHERE tenant_id = $1 AND device_id = $2 FOR UPDATE`, [tenantId, deviceId]);
    if (!invRow) return null;
    const inv = toInventory(invRow);
    const { assessment, latestAt } = await latestAssessment(m, tenantId, deviceId);
    const matches = await this.computeMatches(m, inv, assessment);
    const cves = [...new Set(matches.map((x) => x.cveId).filter(Boolean))] as string[];
    const cveRows: any[] = cves.length ? await m.query(
      `SELECT cve_id, description, cvss_v3_score, cvss_v3_vector, cvss_v4_score, cvss_v4_vector FROM vuln_cve WHERE cve_id = ANY($1::text[])`, [cves]) : [];
    const kevRows: any[] = cves.length ? await m.query(`SELECT cve_id, due_date::text AS due_date FROM vuln_kev WHERE cve_id = ANY($1::text[])`, [cves]) : [];
    const cveBy = new Map(cveRows.map((r) => [r.cve_id, r]));
    const kevBy = new Map(kevRows.map((r) => [r.cve_id, r]));

    const existing: any[] = await m.query(`SELECT * FROM vuln_finding WHERE tenant_id = $1 AND device_id = $2`, [tenantId, deviceId]);
    const byKey = new Map(existing.map((f) => [f.match_key, f]));
    const summary: MatchSummary = { deviceId, matched: matches.length, opened: 0, reopened: 0, fixed: 0, unmatched: 0 };
    const seen = new Set<string>();

    for (const x of matches) {
      seen.add(x.matchKey);
      const sev = resolveSeverity(x, x.cveId ? cveBy.get(x.cveId) : undefined);
      const kev = x.cveId ? kevBy.get(x.cveId) : undefined;
      const summaryText = (x.cveId && cveBy.get(x.cveId)?.description) || x.summary;
      const evidence = { ...x.evidence, advisories: x.advisoryIds, snapshot_id: inv.snapshotId, collected_at: inv.collectedAt,
        ...(x.matchSource === 'msrc_kb' && assessment ? { assessed_at: assessment.assessedAt } : {}),
        ...(x.cveId && cveBy.get(x.cveId)?.cvss_v4_score != null ? { cvss_v4: { score: Number(cveBy.get(x.cveId).cvss_v4_score), vector: cveBy.get(x.cveId).cvss_v4_vector } } : {}) };
      const cols = {
        hostname: inv.hostname, vuln_id: x.vulnId, cve_id: x.cveId, advisory_id: x.advisoryIds.join(', ').slice(0, 512),
        component_key: x.componentKey, component: x.component.slice(0, 1024), component_source: x.componentSource,
        installed_version: x.installedVersion, fixed_version: x.fixedVersion, fixed_kb: x.fixedKb, match_source: x.matchSource,
        confidence: x.confidence, severity: sev.severity, cvss_score: sev.cvss_score, cvss_version: sev.cvss_version,
        cvss_vector: sev.cvss_vector, kev: !!kev, kev_due_date: kev?.due_date ?? null, summary: summaryText ? String(summaryText).slice(0, 2000) : null,
        evidence: JSON.stringify(evidence), last_snapshot_id: inv.snapshotId,
      };
      const prev = byKey.get(x.matchKey);
      if (!prev) {
        await m.query(
          `INSERT INTO vuln_finding (tenant_id, device_id, match_key, ${Object.keys(cols).join(', ')}, state, first_seen_at, last_seen_at)
           VALUES ($1, $2, $3, ${Object.keys(cols).map((_, i) => `$${i + 4}${Object.keys(cols)[i] === 'evidence' ? '::jsonb' : ''}`).join(', ')}, 'open', $${Object.keys(cols).length + 4}, $${Object.keys(cols).length + 4})`,
          [tenantId, deviceId, x.matchKey, ...Object.values(cols), now]);
        summary.opened++;
        continue;
      }
      let state = prev.state;
      const extra: Record<string, unknown> = { unmatched_since: null };
      if (prev.state === 'fixed') {
        state = 'open';
        Object.assign(extra, { reopened_at: now, fixed_at: null, fixed_evidence: null });
        summary.reopened++;
      } else if (prev.state === 'accepted' && prev.accepted_until && new Date(prev.accepted_until) < now) {
        state = 'open';
      }
      const all: Record<string, unknown> = { ...cols, ...extra, state, last_seen_at: now, updated_at: now };
      const keys = Object.keys(all);
      await m.query(
        `UPDATE vuln_finding SET ${keys.map((k, i) => `${k} = $${i + 2}${k === 'evidence' || k === 'fixed_evidence' ? '::jsonb' : ''}`).join(', ')} WHERE id = $1`,
        [prev.id, ...keys.map((k) => all[k])]);
    }

    for (const f of existing) {
      if (seen.has(f.match_key) || f.state === 'fixed') continue;
      const d = decideFixed(f, inv, assessment);
      if (d.fixed) {
        await m.query(
          `UPDATE vuln_finding SET state = 'fixed', fixed_at = $2, fixed_evidence = $3::jsonb, unmatched_since = NULL, updated_at = $2 WHERE id = $1`,
          [f.id, now, JSON.stringify(d.evidence)]);
        summary.fixed++;
      } else {
        await m.query(
          `UPDATE vuln_finding SET unmatched_since = coalesce(unmatched_since, $2), updated_at = $2,
                  state = CASE WHEN state = 'accepted' AND accepted_until IS NOT NULL AND accepted_until < $2 THEN 'open' ELSE state END
            WHERE id = $1`, [f.id, now]);
        summary.unmatched++;
      }
    }
    await m.query(
      `UPDATE vuln_device_inventory SET matched_at = $3, matched_snapshot_id = snapshot_id, matched_feed_generation = $4,
              matched_patch_at = $5, match_error = NULL
        WHERE tenant_id = $1 AND device_id = $2`, [tenantId, deviceId, now, generation, latestAt]);
    return summary;
  }

  /** Devices of one tenant whose inventory, feeds or patch assessment changed since their last match. */
  async pending(m: EntityManager, tenantId: string, generation: number, limit: number): Promise<string[]> {
    const rows: any[] = await m.query(
      `SELECT d.device_id FROM vuln_device_inventory d
        WHERE d.tenant_id = $1 AND (
              d.matched_at IS NULL OR d.matched_snapshot_id IS DISTINCT FROM d.snapshot_id
           OR coalesce(d.matched_feed_generation, 0) < $2
           OR EXISTS (SELECT 1 FROM security_event s WHERE s.tenant_id = d.tenant_id AND s.device_id = d.device_id
                        AND s.event_type = 'patch_status' AND s.occurred_at > coalesce(d.matched_patch_at, 'epoch'::timestamptz)))
        ORDER BY d.matched_at NULLS FIRST LIMIT $3`, [tenantId, generation, limit]);
    return rows.map((r) => r.device_id);
  }

  /** One pass over every tenant. Each device in its own transaction. */
  async runOnce(limitPerTenant = 50): Promise<MatchSummary[]> {
    const generation = await feedGeneration(this.ds);
    const tenants: { id: string }[] = await this.ds.query('SELECT id FROM tenant');
    const done: MatchSummary[] = [];
    for (const t of tenants) {
      const devices = await this.ds.transaction(async (m) => { await bindTenant(m, t.id); return this.pending(m, t.id, generation, limitPerTenant); });
      for (const deviceId of devices) {
        try {
          const s = await this.ds.transaction(async (m) => {
            await bindTenant(m, t.id);
            return this.matchDevice(m, t.id, deviceId, generation);
          });
          if (s) {
            done.push(s);
            this.log(`matched ${deviceId}: ${s.matched} match(es), ${s.opened} new, ${s.reopened} reopened, ${s.fixed} fixed`);
          }
        } catch (err) {
          const msg = String((err as Error)?.message ?? err).slice(0, 2000);
          this.log(`match ${deviceId} failed: ${msg}`);
          await this.ds.transaction(async (m) => {
            await bindTenant(m, t.id);
            await m.query(`UPDATE vuln_device_inventory SET match_error = $3, matched_at = now(), matched_snapshot_id = snapshot_id,
                                  matched_feed_generation = $4 WHERE tenant_id = $1 AND device_id = $2`, [t.id, deviceId, msg, generation]);
          }).catch(() => undefined);
        }
      }
    }
    return done;
  }
}

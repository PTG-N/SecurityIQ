import { BadRequestException, ConflictException, Injectable, Logger, NotFoundException, OnModuleDestroy, Optional } from '@nestjs/common';
import { Interval } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { randomBytes } from 'node:crypto';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../../common/audit/audit.service';
import { Principal } from '../../../common/auth/principal';
import { AgentCommandService } from '../../agent-control/agent-command.service';
import { bindTenant, resolveSeverity, VulnMatcher } from '../../vuln-intel/matching/matcher';
import { OsvAffected } from '../../vuln-intel/matching/linux';
import { Match } from '../../vuln-intel/matching/types';
import { ContainerPackage, SCAN_KEY_RE } from './inventory';
import { apkComponents, containerFindingKey, dpkgInventory, ImageForMatching, matchApk, matchPlan, scannerSeverity } from './match';
import { lockAuditChain, sq } from '../sql-rows';

export const CONTAINER_SOURCE = 'securityiq-container';
const DEVICE_RE = /^[A-Za-z0-9._:-]{1,256}$/;
/** A scan whose inventory has not arrived this long after the request fails. */
const NO_RESULT_MINUTES = 60;
/** A summary whose image parts are still missing this long after it arrived finalises as partial. */
const MISSING_PARTS_MINUTES = 10;

export function newScanKey(): string {
  return `cis-${randomBytes(12).toString('hex')}`;
}

const text = (v: unknown, max: number) => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max) : '');

export function scanView(s: any) {
  return {
    request_key: s.scan_key, device_id: s.device_id, hostname: s.hostname ?? null, status: s.status, reason: s.reason,
    requested_by: s.requested_by, created_at: s.created_at, finished_at: s.finished_at, cancelled_by: s.cancelled_by,
    detail: s.detail, command_id: s.command_id, command_status: s.command_status ?? null,
    images_found: s.images_found, images_scanned: s.images_scanned, findings: s.findings_count, summary: s.summary ?? null,
  };
}

/**
 * Container image scans (decision 15): COLLECT_CONTAINER_IMAGES to one
 * enrolled device, its container_inventory parts, OSV matching of each
 * image's packages, findings in `vulnerability` (source securityiq-container),
 * validation by a later complete inventory, cancel.
 */
@Injectable()
export class ContainersService implements OnModuleDestroy {
  private readonly logger = new Logger('vuln-mgmt/containers');
  private running = false;
  private stopped = false;
  private readonly matcher: VulnMatcher;

  constructor(
    @InjectDataSource() private readonly ds: DataSource,
    private readonly audit: AuditService,
    @Optional() private readonly commands?: AgentCommandService,
  ) {
    this.matcher = new VulnMatcher(ds);
  }

  onModuleDestroy() { this.stopped = true; }

  async requestScan(m: EntityManager, p: Principal, body: Record<string, unknown>) {
    await lockAuditChain(m, p.tenantId);
    const deviceId = text(body?.device_id, 256);
    if (!deviceId || !DEVICE_RE.test(deviceId)) throw new BadRequestException('device_id is required (an enrolled device).');
    const [agent] = await sq(m, `SELECT device_id, status, platform FROM device_agent WHERE tenant_id = $1 AND device_id = $2`, [p.tenantId, deviceId]);
    if (!agent || agent.status === 'revoked') throw new BadRequestException(`${deviceId} is not an enrolled SecurityIQ agent of this tenant.`);
    if (agent.platform && agent.platform !== 'linux') {
      throw new BadRequestException(`${deviceId} runs ${agent.platform}: container image stores are read on Linux hosts only.`);
    }
    if (!this.commands) throw new BadRequestException('Agent commands are not available on this server.');
    const key = newScanKey();
    const reason = text(body?.reason, 500) || null;
    await sq(m, `INSERT INTO container_scan (tenant_id, scan_key, device_id, reason, requested_by) VALUES ($1, $2, $3, $4, $5)`,
      [p.tenantId, key, deviceId, reason, p.userId]);
    const cmd = await this.commands.issueOperatorCommand(m, {
      tenantId: p.tenantId, deviceId, type: 'COLLECT_CONTAINER_IMAGES', params: { scanId: key }, actor: p.userId,
    });
    await sq(m, `UPDATE container_scan SET command_id = $3 WHERE tenant_id = $1 AND scan_key = $2`, [p.tenantId, key, cmd.id]);
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'vulnerability.container_scan_requested', targetType: 'container_scan', targetId: key,
      payload: { deviceId, commandId: cmd.id, reason },
    });
    return this.getScan(m, p.tenantId, key);
  }

  private async refreshCommandStates(m: EntityManager, tenantId: string) {
    // A command that ended without an inventory ends its scan.
    await sq(m, 
      `UPDATE container_scan s SET status = 'failed', finished_at = now(), updated_at = now(),
              detail = left('the agent answered ' || c.status || coalesce(': ' || (c.result ->> 'detail'), ''), 2000)
         FROM agent_command c
        WHERE s.tenant_id = $1 AND c.tenant_id = $1 AND c.id::text = s.command_id AND s.status = 'queued'
          AND c.status IN ('failed', 'rejected', 'unsupported', 'expired')`, [tenantId]);
    await sq(m, 
      `UPDATE container_scan SET status = 'expired', finished_at = now(), updated_at = now(),
              detail = 'no inventory arrived within ${NO_RESULT_MINUTES} minutes of the request'
        WHERE tenant_id = $1 AND status IN ('queued', 'collecting') AND created_at < now() - interval '${NO_RESULT_MINUTES} minutes'
          AND NOT EXISTS (SELECT 1 FROM container_image_part p WHERE p.tenant_id = container_scan.tenant_id AND p.scan_key = container_scan.scan_key AND p.image_id = 'summary')`,
      [tenantId]);
  }

  async listScans(m: EntityManager, tenantId: string, q: Record<string, unknown> = {}) {
    await this.refreshCommandStates(m, tenantId);
    const device = text(q.device_id, 256);
    const limit = Math.min(Math.max(Number(q.limit) || 100, 1), 500);
    const rows = await sq(m, 
      `SELECT s.*, c.status AS command_status, a.hostname FROM container_scan s
         LEFT JOIN agent_command c ON c.tenant_id = s.tenant_id AND c.id::text = s.command_id
         LEFT JOIN device_agent a ON a.tenant_id = s.tenant_id AND a.device_id = s.device_id
        WHERE s.tenant_id = $1 AND ($2::text = '' OR s.device_id = $2) ORDER BY s.created_at DESC LIMIT ${limit}`, [tenantId, device]);
    return { items: rows.map(scanView) };
  }

  async getScan(m: EntityManager, tenantId: string, key: string) {
    if (!SCAN_KEY_RE.test(key)) throw new NotFoundException('No such container scan.');
    await this.refreshCommandStates(m, tenantId);
    const [s] = await sq(m, 
      `SELECT s.*, c.status AS command_status, a.hostname FROM container_scan s
         LEFT JOIN agent_command c ON c.tenant_id = s.tenant_id AND c.id::text = s.command_id
         LEFT JOIN device_agent a ON a.tenant_id = s.tenant_id AND a.device_id = s.device_id
        WHERE s.tenant_id = $1 AND s.scan_key = $2`, [tenantId, key]);
    if (!s) throw new NotFoundException('No such container scan.');
    const images = await sq(m, 
      `SELECT image_id, repo_tags, store, created, os, package_db, packages_available, unavailable_reason, package_count, collected_at, present, open_findings
         FROM container_image WHERE tenant_id = $1 AND device_id = $2 AND scan_key = $3 ORDER BY open_findings DESC, image_id`, [tenantId, s.device_id, key]);
    const findings = await sq(m, 
      `SELECT finding_key, cve, name, severity, cvss, status, affected_component, solution, first_seen_at, last_seen_at
         FROM vulnerability WHERE tenant_id = $1 AND source_system = $2 AND scan_report_id = $3
        ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, cvss DESC LIMIT 1000`,
      [tenantId, CONTAINER_SOURCE, key]);
    return { scan: scanView(s), images, findings };
  }

  async cancelScan(m: EntityManager, p: Principal, key: string, body: Record<string, unknown>) {
    await lockAuditChain(m, p.tenantId);
    if (!SCAN_KEY_RE.test(key)) throw new NotFoundException('No such container scan.');
    const note = text(body?.reason, 500) || 'cancelled';
    const [row] = await sq(m, 
      `UPDATE container_scan SET status = 'cancelled', finished_at = now(), cancelled_by = $3, detail = $4, updated_at = now()
        WHERE tenant_id = $1 AND scan_key = $2 AND status IN ('queued', 'collecting') RETURNING *`, [p.tenantId, key, p.userId, note]);
    if (!row) {
      const [s] = await sq(m, `SELECT status FROM container_scan WHERE tenant_id = $1 AND scan_key = $2`, [p.tenantId, key]);
      if (!s) throw new NotFoundException('No such container scan.');
      throw new ConflictException(`Container scan ${key} is ${s.status}; only queued or collecting scans can be cancelled.`);
    }
    await sq(m, `DELETE FROM container_image_part WHERE tenant_id = $1 AND scan_key = $2`, [p.tenantId, key]);
    const [cmd] = await sq(m, `SELECT status FROM agent_command WHERE tenant_id = $1 AND id::text = $2`, [p.tenantId, row.command_id]);
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'vulnerability.container_scan_cancelled', targetType: 'container_scan', targetId: key,
      payload: { note, commandStatus: cmd?.status ?? null },
    });
    return {
      ...scanView(row),
      note: cmd && cmd.status === 'queued'
        ? 'Cancelled before the agent fetched the command; any later answer is discarded.'
        : 'Cancelled. The read-only inventory may already have run on the device; its results are discarded.',
    };
  }

  async images(m: EntityManager, tenantId: string, deviceId: string) {
    const id = text(deviceId, 256);
    const rows = await sq(m, 
      `SELECT image_id, repo_tags, store, created, os, package_db, packages_available, unavailable_reason, package_count, scan_key,
              collected_at, present, matched_at, open_findings
         FROM container_image WHERE tenant_id = $1 AND device_id = $2 ORDER BY present DESC, open_findings DESC, collected_at DESC`, [tenantId, id]);
    const [last] = await sq(m, 
      `SELECT scan_key, status, finished_at, summary FROM container_scan WHERE tenant_id = $1 AND device_id = $2 ORDER BY created_at DESC LIMIT 1`, [tenantId, id]);
    return {
      device_id: id, items: rows, last_scan: last ? { request_key: last.scan_key, status: last.status, finished_at: last.finished_at, stores: last.summary?.stores ?? [] } : null,
      note: rows.length ? undefined : 'No container image inventory for this device yet: request a container scan (Linux hosts only).',
    };
  }

  // ── Processing (background) ─────────────────────────────────────────────

  @Interval(15_000)
  async tick(): Promise<void> {
    if (this.running || this.stopped || process.env.VULN_CONTAINER_PROCESSOR === 'false') return;
    this.running = true;
    try {
      const tenants: { id: string }[] = await this.ds.query('SELECT id FROM tenant');
      for (const t of tenants) {
        try {
          await this.ds.transaction(async (m) => { await bindTenant(m, t.id); await this.process(m, t.id); });
        } catch (err) {
          this.logger.error(`tenant ${t.id}: ${(err as Error).message}`);
        }
      }
    } catch (err) {
      this.logger.warn(`processor: ${(err as Error).message}`);
    } finally {
      this.running = false;
    }
  }

  /** Finalise every collecting scan whose summary arrived. Returns the finished scan keys. */
  async process(m: EntityManager, tenantId: string): Promise<string[]> {
    await this.refreshCommandStates(m, tenantId);
    const ready = await sq(m, 
      `SELECT s.scan_key, s.device_id, p.body AS summary, p.received_at
         FROM container_scan s JOIN container_image_part p ON p.tenant_id = s.tenant_id AND p.scan_key = s.scan_key AND p.image_id = 'summary'
        WHERE s.tenant_id = $1 AND s.status = 'collecting' ORDER BY s.created_at LIMIT 20 FOR UPDATE OF s SKIP LOCKED`, [tenantId]);
    const done: string[] = [];
    for (const r of ready) {
      if (await this.finalise(m, tenantId, r.scan_key, r.device_id, r.summary, new Date(r.received_at))) done.push(r.scan_key);
    }
    return done;
  }

  private async finalise(m: EntityManager, tenantId: string, key: string, deviceId: string, summary: any, summaryAt: Date): Promise<boolean> {
    const parts = await sq(m, 
      `SELECT image_id, part, parts, body FROM container_image_part WHERE tenant_id = $1 AND scan_key = $2 AND image_id <> 'summary' ORDER BY image_id, part`,
      [tenantId, key]);
    const byImage = new Map<string, any[]>();
    for (const p of parts) byImage.set(p.image_id, [...(byImage.get(p.image_id) ?? []), p]);
    const listed: string[] = Array.isArray(summary?.images) ? summary.images : [];
    const completeImages = listed.filter((id) => {
      const ps = byImage.get(id) ?? [];
      return ps.length > 0 && ps.length === ps[0].parts;
    });
    const missing = listed.length - completeImages.length;
    if (missing > 0 && Date.now() - summaryAt.getTime() < MISSING_PARTS_MINUTES * 60_000) return false; // parts still on the way
    const now = new Date();
    let findings = 0;
    const unmatched: { image_id: string; reason: string }[] = [];
    for (const id of completeImages) {
      const ps = byImage.get(id)!;
      const head = ps[0].body;
      const packages: ContainerPackage[] = ps.flatMap((p) => p.body.packages ?? []);
      const img: ImageForMatching = { imageId: id, os: head.os ?? {}, packageDb: head.package_db, packages };
      const plan: ReturnType<typeof matchPlan> = head.packages_available ? matchPlan(img) : { kind: null, reason: head.reason ?? 'packages not available' };
      let matches: Match[] = [];
      if (plan.kind === 'dpkg') {
        matches = await this.matcher.computeMatches(m, dpkgInventory(deviceId, key, now.toISOString(), img), null);
      } else if (plan.kind === 'apk') {
        const names = apkComponents(packages).map((c) => c.origin);
        const affected: OsvAffected[] = names.length ? await sq(m, 
          `SELECT osv_id, ecosystem, package, introduced, fixed, last_affected, versions, cve_ids, summary, severity_label,
                  cvss_v3_vector, cvss_v3_score, cvss_v4_vector
             FROM vuln_osv_affected WHERE package = ANY($1::text[]) AND ecosystem = $2`, [names, plan.ecosystem]) : [];
        matches = matchApk(packages, plan.ecosystem!, affected);
      } else {
        unmatched.push({ image_id: id, reason: plan.reason ?? 'not matched' });
      }
      const label = (head.repo_tags?.[0] as string | undefined) ?? id.slice(0, 12);
      const seen = new Set<string>();
      findings += await this.upsertFindings(m, tenantId, deviceId, key, id, label, matches, seen, now);
      // Validation: a complete inventory of the image that no longer matches closes its earlier findings.
      if (plan.kind) {
        await sq(m, 
          `UPDATE vulnerability SET status = 'resolved', validated_at = $5, validation_report_id = $4, updated_at = now()
            WHERE tenant_id = $1 AND source_system = '${CONTAINER_SOURCE}' AND device_id = $2 AND finding_key LIKE $3
              AND status IN ('open', 'remediating', 'pending_validation') AND NOT (finding_key = ANY($6::text[]))`,
          [tenantId, deviceId, `ctr:${deviceId.replace(/[%_\\]/g, '\\$&')}:${id.slice(0, 16)}:%`, key, now, [...seen]]);
      }
      const [{ open }] = await sq(m, 
        `SELECT count(*)::int AS open FROM vulnerability WHERE tenant_id = $1 AND source_system = '${CONTAINER_SOURCE}' AND device_id = $2
            AND finding_key LIKE $3 AND status NOT IN ('resolved', 'accepted', 'false_positive')`,
        [tenantId, deviceId, `ctr:${deviceId.replace(/[%_\\]/g, '\\$&')}:${id.slice(0, 16)}:%`]);
      await sq(m, 
        `INSERT INTO container_image (tenant_id, device_id, image_id, repo_tags, store, created, os, package_db, packages_available,
                unavailable_reason, packages, package_count, scan_key, collected_at, present, matched_at, open_findings)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11::jsonb, $12, $13, $14, true, $15, $16)
         ON CONFLICT (tenant_id, device_id, image_id) DO UPDATE SET repo_tags = EXCLUDED.repo_tags, store = EXCLUDED.store,
                created = EXCLUDED.created, os = EXCLUDED.os, package_db = EXCLUDED.package_db, packages_available = EXCLUDED.packages_available,
                unavailable_reason = EXCLUDED.unavailable_reason, packages = EXCLUDED.packages, package_count = EXCLUDED.package_count,
                scan_key = EXCLUDED.scan_key, collected_at = EXCLUDED.collected_at, present = true, matched_at = EXCLUDED.matched_at,
                open_findings = EXCLUDED.open_findings`,
        [tenantId, deviceId, id, head.repo_tags ?? [], head.store, head.created ? new Date(head.created) : null, JSON.stringify(head.os ?? {}),
          head.package_db, head.packages_available === true && !!plan.kind, plan.kind ? null : (plan.reason ?? head.reason ?? null),
          JSON.stringify(packages.slice(0, 20000)), packages.length, key, now, plan.kind ? now : null, open]);
    }
    // Images gone from the host (only a complete inventory says so).
    let removed = 0;
    if (summary?.complete === true && missing === 0) {
      const gone = await sq(m, 
        `UPDATE container_image SET present = false, open_findings = 0 WHERE tenant_id = $1 AND device_id = $2 AND present
            AND NOT (image_id = ANY($3::text[])) RETURNING image_id`, [tenantId, deviceId, listed]);
      for (const g of gone) {
        await sq(m, 
          `UPDATE vulnerability SET status = 'resolved', validated_at = $4, validation_report_id = $5, updated_at = now(),
                  description = left(coalesce(description, '') || ' [image no longer on the host]', 4000)
            WHERE tenant_id = $1 AND source_system = '${CONTAINER_SOURCE}' AND device_id = $2 AND finding_key LIKE $3
              AND status IN ('open', 'remediating', 'pending_validation')`,
          [tenantId, deviceId, `ctr:${deviceId.replace(/[%_\\]/g, '\\$&')}:${String(g.image_id).slice(0, 16)}:%`, now, key]);
        removed++;
      }
    }
    const complete = summary?.complete === true && missing === 0;
    const sum = { stores: summary?.stores ?? [], errors: summary?.errors ?? [], truncated: summary?.truncated === true, images_missing_parts: missing,
      images_not_matched: unmatched, images_removed: removed };
    await sq(m, 
      `UPDATE container_scan SET status = $3, finished_at = $4, images_found = $5, images_scanned = $6, findings_count = $7, summary = $8::jsonb,
              detail = $9, updated_at = now() WHERE tenant_id = $1 AND scan_key = $2`,
      [tenantId, key, complete ? 'completed' : 'partial', now, listed.length, completeImages.length, findings, JSON.stringify(sum),
        complete ? null : (missing ? `${missing} image(s) arrived incomplete` : 'the agent reported an incomplete inventory')]);
    await sq(m, `DELETE FROM container_image_part WHERE tenant_id = $1 AND scan_key = $2`, [tenantId, key]);
    await lockAuditChain(m, tenantId);
    await this.audit.append(m, {
      tenantId, actor: 'system:vuln-mgmt', action: 'vulnerability.container_scan_finished', targetType: 'container_scan', targetId: key,
      payload: { status: complete ? 'completed' : 'partial', images: listed.length, scanned: completeImages.length, findings, removed },
    });
    return true;
  }

  private async upsertFindings(m: EntityManager, tenantId: string, deviceId: string, key: string, imageId: string, label: string,
    matches: Match[], seen: Set<string>, now: Date): Promise<number> {
    if (!matches.length) return 0;
    const cveIds = [...new Set(matches.map((x) => x.cveId).filter((c): c is string => !!c))];
    const cves = cveIds.length ? await sq(m, `SELECT * FROM vuln_cve WHERE cve_id = ANY($1::text[])`, [cveIds]) : [];
    const kev = cveIds.length ? await sq(m, `SELECT cve_id, due_date FROM vuln_kev WHERE cve_id = ANY($1::text[])`, [cveIds]) : [];
    const epss = cveIds.length ? await sq(m, `SELECT cve_id, epss FROM vuln_epss WHERE cve_id = ANY($1::text[])`, [cveIds]) : [];
    const cveBy = new Map<string, any>(cves.map((c: any) => [c.cve_id, c]));
    const kevBy = new Map<string, any>(kev.map((c: any) => [c.cve_id, c]));
    const epssBy = new Map<string, number>(epss.map((c: any) => [c.cve_id, Number(c.epss)]));
    let n = 0;
    for (const x of matches.slice(0, 5000)) {
      const fk = containerFindingKey(deviceId, imageId, x.componentKey, x.vulnId);
      seen.add(fk);
      const sev = resolveSeverity(x, x.cveId ? cveBy.get(x.cveId) : undefined);
      const s = scannerSeverity(sev.severity);
      const summaryText = (x.cveId && cveBy.get(x.cveId)?.description) || x.summary || '';
      const desc = [`Image ${label} (${imageId.slice(0, 12)}): ${x.component} ${x.installedVersion ?? ''} matches ${x.advisoryIds.join(', ')}.`,
        summaryText, s.note].filter(Boolean).join(' ').slice(0, 4000);
      const k = x.cveId ? kevBy.get(x.cveId) : undefined;
      await sq(m, 
        `INSERT INTO vulnerability (tenant_id, finding_key, device_id, cve, name, cvss, severity, description, affected_component, port,
                source_system, scan_report_id, scanned_at, scan_age_hours, status, first_seen_at, last_seen_at, solution, detection_method,
                protocol, service, finding_type, cpe, host_address, correlated_sources, kev_listed, kev_due_date, epss_score)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL, $10, $11, $12, 0, 'open', $12, $12, $13, 'container:osv', NULL, NULL, 'vulnerability',
                NULL, NULL, ARRAY[$10]::text[], $14, $15, $16)
         ON CONFLICT (tenant_id, finding_key) DO UPDATE SET last_seen_at = EXCLUDED.last_seen_at, scanned_at = EXCLUDED.scanned_at,
                scan_report_id = EXCLUDED.scan_report_id, severity = EXCLUDED.severity, cvss = EXCLUDED.cvss, description = EXCLUDED.description,
                kev_listed = EXCLUDED.kev_listed, kev_due_date = EXCLUDED.kev_due_date, epss_score = EXCLUDED.epss_score, scan_age_hours = 0,
                updated_at = now(),
                status = CASE WHEN vulnerability.status IN ('pending_validation', 'remediating', 'resolved') THEN 'open' ELSE vulnerability.status END,
                validated_at = CASE WHEN vulnerability.status = 'resolved' THEN NULL ELSE vulnerability.validated_at END,
                validation_report_id = CASE WHEN vulnerability.status = 'resolved' THEN NULL ELSE vulnerability.validation_report_id END`,
        [tenantId, fk, deviceId, x.cveId, `${x.vulnId}: ${x.component} ${x.installedVersion ?? ''} in ${label}`.slice(0, 500),
          sev.cvss_score != null && sev.cvss_score >= 0 && sev.cvss_score <= 10 ? sev.cvss_score : 0, s.severity, desc,
          `${label}: ${x.component} ${x.installedVersion ?? ''}`.slice(0, 500), CONTAINER_SOURCE, key, now,
          x.fixedVersion ? `Rebuild the image with ${x.component} ${x.fixedVersion} or later.` : 'No fixed version is published yet.',
          !!k, k?.due_date ?? null, x.cveId && epssBy.has(x.cveId) ? epssBy.get(x.cveId) : null]);
      n++;
    }
    return n;
  }
}

import {
  BadRequestException, ConflictException, ForbiddenException, Inject, Injectable, Logger, NotFoundException, Optional,
  ServiceUnavailableException,
} from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { AgentDeviceContext, withTenant } from '../agent-control/agent-tenancy';
import { CommandKeyService, CommandKeyUnavailableError, DeviceKeyRefusedError } from '../agent-control/keys/command-key.service';
import { NETSCAN_SOURCE, ParsedResult, ResultError, netscanFindingKey, parseScanResult, resolvableCheck } from './wire/results';
import { JOB_KEY_RE, LIMITS, SCAN_PROFILES, WireScanJob, checkScope, parsePrefix, scanJobSigningBytes } from './wire/scan-job';
import * as SQL from './wire/sql';

/** A CVE the shared matcher found for a CPE (vuln lane, decision 14 1a). */
export interface CveMatch { cve: string; cvss: number | null; severity: 'critical' | 'high' | 'medium' | 'low' | 'info'; title: string; description?: string | null }

/**
 * Optional provider: CPE -> CVEs from the shared vulnerability data the
 * agent CVE-matching lane imports. Without it, network findings are stored
 * as exposure / misconfiguration only and the CPE is kept on each finding
 * and port so they can be matched later.
 */
export const NETSCAN_CVE_MATCHER = 'NETSCAN_CVE_MATCHER';
export interface CveMatcher { matchCpe(manager: EntityManager, tenantId: string, cpe: string): Promise<CveMatch[]> }

function rows<T = any>(r: any): T[] {
  if (Array.isArray(r) && r.length === 2 && Array.isArray(r[0]) && typeof r[1] === 'number') return r[0];
  return Array.isArray(r) ? r : [];
}

function strList(v: unknown, max: number, itemMax: number): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string').slice(0, max).map((x) => x.slice(0, itemMax)) : [];
}

const HOSTNAME_RE = /^[A-Za-z0-9._-]{1,253}$/;
const SEVERITY_CVSS_NONE = 0;

/**
 * The scanner node's side (docs/agent/WIRE.md "Network scanner"). Every
 * route is behind AgentRequestGuard (mTLS client certificate + request
 * signature with the enrolled key), and every call here also requires the
 * device to be a registered, active scanner: a device enrolled with an
 * ordinary agent token can never pull a scan job.
 */
@Injectable()
export class NetworkScanAgentService {
  private readonly logger = new Logger('network-scan-agent');

  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    private readonly keys: CommandKeyService,
    private readonly audit: AuditService,
    @Optional() @Inject(NETSCAN_CVE_MATCHER) private readonly matcher?: CveMatcher,
  ) {}

  private async scanner(m: EntityManager, device: AgentDeviceContext) {
    const [s] = rows(await m.query(SQL.SCANNER_SQL, [device.tenantId, device.deviceId]));
    if (!s || s.status !== 'active') throw new ForbiddenException('This device is not an active network scanner.');
    return s;
  }

  /** First call after start: bind the device to the scanner role, once, through its enrolment token. */
  async register(device: AgentDeviceContext, body: unknown) {
    const b = (typeof body === 'object' && body !== null ? body : {}) as Record<string, unknown>;
    const allow = strList(b.allow_ranges, 256, 64);
    if (allow.length === 0 || allow.some((r) => !('prefix' in parsePrefix(r)))) {
      throw new BadRequestException('allow_ranges must list the scanner\'s --allow CIDR ranges.');
    }
    const hostname = typeof b.hostname === 'string' && HOSTNAME_RE.test(b.hostname) ? b.hostname : null;
    const profiles = strList(b.profiles, 8, 16).filter((x) => (SCAN_PROFILES as readonly string[]).includes(x));
    return withTenant(this.dataSource, device.tenantId, async (m) => {
      const [prior] = rows(await m.query(SQL.SCANNER_SQL, [device.tenantId, device.deviceId]));
      if (prior?.status === 'revoked') throw new ForbiddenException('This scanner was revoked.');
      let name = prior?.name as string | undefined;
      if (!prior) {
        const [tok] = rows(await m.query(SQL.SCANNER_TOKEN_FOR_DEVICE_SQL, [device.tenantId, device.deviceId]));
        if (!tok) {
          await this.audit.append(m, {
            tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: 'network_scan.scanner_registration_refused',
            targetType: 'device_agent', targetId: device.deviceId, payload: { reason: 'not enrolled with a scanner token' },
          });
          throw new ForbiddenException('This device was not enrolled with a network scanner token.');
        }
        name = tok.name;
      }
      const version = typeof b.version === 'string' ? b.version.slice(0, 64) : null;
      const [row] = rows(await m.query(SQL.UPSERT_SCANNER_SQL, [
        device.tenantId, device.deviceId, name, hostname, version, allow, profiles, b.icmp === true,
      ]));
      if (!row) throw new ForbiddenException('This scanner was revoked.');
      if (!prior) {
        await this.audit.append(m, {
          tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: 'network_scan.scanner_registered',
          targetType: 'network_scanner', targetId: device.deviceId, payload: { name, hostname, version, allowRanges: allow },
        });
      }
      return { scanner_id: device.deviceId, name, status: row.status };
    });
  }

  async heartbeat(device: AgentDeviceContext, body: unknown) {
    const b = (typeof body === 'object' && body !== null ? body : {}) as Record<string, unknown>;
    const state = b.state === 'running' ? 'running' : 'idle';
    const job = typeof b.current_job === 'string' && JOB_KEY_RE.test(b.current_job) ? b.current_job : null;
    return withTenant(this.dataSource, device.tenantId, async (m) => {
      const s = await this.scanner(m, device);
      const allow = strList(b.allow_ranges, 256, 64);
      await m.query(SQL.HEARTBEAT_SQL, [device.tenantId, device.deviceId, typeof b.version === 'string' ? b.version.slice(0, 64) : s.version,
        state, job, allow.length ? allow : s.allow_ranges]);
      return { ok: true };
    });
  }

  /**
   * The next approved job whose window is open, signed now with the
   * device's command key (WIRE.md "Scan job signature"), or null. The
   * approved ranges are re-read: a range retired after approval cancels
   * the job rather than sending it.
   */
  async next(device: AgentDeviceContext): Promise<{ job: WireScanJob | null; poll_after_seconds: number }> {
    return withTenant(this.dataSource, device.tenantId, async (m) => {
      const s = await this.scanner(m, device);
      await m.query(SQL.SCANNER_STATE_SQL, [device.tenantId, device.deviceId, 'idle', null]);
      await m.query(SQL.EXPIRE_JOBS_SQL, [device.tenantId]);
      const [job] = rows(await m.query(SQL.NEXT_JOB_SQL, [device.tenantId, device.deviceId]));
      if (!job) return { job: null, poll_after_seconds: 30 };
      const ranges = rows<{ cidr: string }>(await m.query(SQL.ACTIVE_RANGES_SQL, [device.tenantId])).map((r) => r.cidr);
      const sc = checkScope(job.targets, ranges, s.allow_ranges?.length ? s.allow_ranges : null);
      const stillApproved = job.approved_ranges.every((r: string) => ranges.includes(r));
      if (sc.errors.length || !stillApproved) {
        const why = sc.errors.length ? sc.errors.join('; ') : 'an approved range was retired after approval';
        await m.query(SQL.CANCEL_JOB_SQL, [device.tenantId, job.job_key, `not dispatched: ${why}`.slice(0, 500)]);
        await this.audit.append(m, {
          tenantId: device.tenantId, actor: 'system:network-scan', action: 'network_scan.job_cancelled', targetType: 'network_scan_job',
          targetId: job.job_key, payload: { reason: why },
        });
        return { job: null, poll_after_seconds: 1 };
      }
      let signer;
      try {
        signer = (await this.keys.signerForDevice(m, device.tenantId, device.deviceId)).signer;
      } catch (err) {
        if (err instanceof DeviceKeyRefusedError) throw new ForbiddenException('This scanner must re-enrol: its command key was retired.');
        if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException('Scan jobs cannot be signed: no command key.');
        throw err;
      }
      const issued = Math.floor(Date.now() / 1000);
      const notAfter = Math.floor(new Date(job.not_after).getTime() / 1000);
      const expires = Math.min(notAfter, issued + LIMITS.dispatchLifetimeSeconds);
      const wire: WireScanJob = {
        id: job.job_key, scanner_id: device.deviceId, tenant_id: device.tenantId, profile: job.profile, approval_ref: job.approval_ref,
        targets: job.targets, approved_ranges: job.approved_ranges,
        rate: { max_probes_per_second: job.max_probes_per_second, max_probes_per_host_per_second: job.max_probes_per_host_per_second, max_concurrency: job.max_concurrency },
        top_ports: job.top_ports, allow_anonymous_ftp: job.allow_anonymous_ftp,
        issued_at: issued, expires_at: expires, not_before: Math.floor(new Date(job.not_before).getTime() / 1000), not_after: notAfter,
      };
      wire.signature = (await signer.sign(scanJobSigningBytes(wire))).toString('base64');
      await m.query(SQL.DISPATCH_JOB_SQL, [device.tenantId, job.id, new Date(issued * 1000), new Date(expires * 1000)]);
      await this.audit.append(m, {
        tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: 'network_scan.job_dispatched', targetType: 'network_scan_job',
        targetId: job.job_key, payload: { approvalRef: job.approval_ref, targets: job.targets, profile: job.profile, expiresAt: new Date(expires * 1000).toISOString() },
      });
      return { job: wire, poll_after_seconds: 0 };
    });
  }

  /** The scanner's verdict on a dispatched job: running, or refused with its reason. */
  async ack(device: AgentDeviceContext, key: string, body: unknown) {
    if (!JOB_KEY_RE.test(key)) throw new NotFoundException('No such scan job.');
    const b = (typeof body === 'object' && body !== null ? body : {}) as Record<string, unknown>;
    const accepted = b.accepted === true;
    const reason = typeof b.reason === 'string' ? b.reason.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 500) : null;
    return withTenant(this.dataSource, device.tenantId, async (m) => {
      await this.scanner(m, device);
      const [row] = rows(await m.query(SQL.ACK_JOB_SQL, [device.tenantId, key, device.deviceId, accepted ? 'running' : 'refused', accepted ? null : (reason ?? 'refused')]));
      if (!row) throw new ConflictException('This job is not waiting for this scanner\'s acknowledgement.');
      await m.query(SQL.SCANNER_STATE_SQL, [device.tenantId, device.deviceId, accepted ? 'running' : 'idle', accepted ? key : null]);
      await this.audit.append(m, {
        tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: accepted ? 'network_scan.job_started' : 'network_scan.job_refused_by_scanner',
        targetType: 'network_scan_job', targetId: key, payload: accepted ? {} : { reason },
      });
      return { ok: true };
    });
  }

  /** Store a job's result: hosts, findings into the shared store, the job's outcome. */
  async results(device: AgentDeviceContext, key: string, body: unknown) {
    if (!JOB_KEY_RE.test(key)) throw new NotFoundException('No such scan job.');
    return withTenant(this.dataSource, device.tenantId, async (m) => {
      await this.scanner(m, device);
      const [job] = rows(await m.query(SQL.JOB_FOR_UPDATE_SQL, [device.tenantId, key]));
      if (!job || job.scanner_device_id !== device.deviceId) throw new NotFoundException('No such scan job for this scanner.');
      if (!['dispatched', 'running'].includes(job.status)) throw new ConflictException(`Scan job ${key} is ${job.status}; it takes no result.`);
      let r: ParsedResult;
      try {
        r = parseScanResult(body, key, job.approved_ranges);
      } catch (err) {
        if (err instanceof ResultError) throw new BadRequestException(err.message);
        throw err;
      }
      const ingest = await this.ingest(m, device.tenantId, job, r);
      const summary = {
        hosts_tried: r.hostsTried, icmp: r.icmp, detail: r.detail, refused: r.refused, out_of_scope_dropped: r.outOfScope,
        probes_refused_scope: r.probes.refusedScope, new_findings: ingest.created, reobserved: ingest.reobserved,
        resolved: ingest.resolved, cve_matching: this.matcher ? 'matched' : 'unavailable', cves: ingest.cves,
      };
      await m.query(SQL.FINISH_JOB_SQL, [device.tenantId, key, device.deviceId, r.status, r.finishedAt, r.hosts.length,
        r.findings.length + ingest.cves, r.probes.count, r.probes.sha256, JSON.stringify(summary)]);
      await m.query(SQL.SCANNER_STATE_SQL, [device.tenantId, device.deviceId, 'idle', null]);
      await this.audit.append(m, {
        tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: 'network_scan.results_received', targetType: 'network_scan_job',
        targetId: key, payload: { status: r.status, hostsUp: r.hosts.length, findings: r.findings.length, probes: r.probes.count,
          probeLogSha256: r.probes.sha256, outOfScopeDropped: r.outOfScope, resolved: ingest.resolved },
      });
      if (r.outOfScope > 0) this.logger.warn(`job ${key}: ${r.outOfScope} host(s)/finding(s) outside the approved ranges dropped (scanner ${device.deviceId})`);
      return { accepted: true, status: r.status, findings: r.findings.length + ingest.cves, new_findings: ingest.created, resolved: ingest.resolved };
    });
  }

  private async deviceFor(m: EntityManager, tenantId: string, address: string, cache: Map<string, string | null>): Promise<string | null> {
    if (cache.has(address)) return cache.get(address)!;
    const found = rows<{ device_id: string }>(await m.query(SQL.ENDPOINT_BY_ADDRESS_SQL, [tenantId, address]));
    const id = found.length === 1 ? found[0].device_id : null;
    cache.set(address, id);
    return id;
  }

  /**
   * Findings go into `vulnerability`, the shared findings store, with
   * source_system securityiq-netscan, finding_type, cpe and host_address.
   * A finding on an address that maps to exactly one enrolled endpoint is
   * attached to that device; otherwise to `host:<address>`. A completed
   * rescan of a host closes (validates) the earlier findings it no longer
   * sees, within what the profile checks.
   */
  private async ingest(m: EntityManager, tenantId: string, job: any, r: ParsedResult) {
    const devices = new Map<string, string | null>();
    const seen = new Set<string>();
    let created = 0, reobserved = 0, resolved = 0, cves = 0;
    const upsert = async (f: { host: string; port: number | null; key: string; cve: string | null; name: string; cvss: number; severity: string;
      description: string | null; component: string | null; solution: string | null; method: string; service: string | null; type: string; cpe: string | null }) => {
      seen.add(f.key);
      const [existing] = rows(await m.query(SQL.FINDING_BY_KEY_SQL, [tenantId, f.key]));
      if (existing) {
        await m.query(SQL.REOBSERVE_FINDING_SQL, [tenantId, f.key, r.finishedAt, job.job_key, f.severity, f.description]);
        reobserved++;
        return;
      }
      const subject = (await this.deviceFor(m, tenantId, f.host, devices)) ?? `host:${f.host}`;
      await m.query(SQL.INSERT_FINDING_SQL, [tenantId, f.key, subject, f.cve, f.name.slice(0, 500), f.cvss, f.severity, f.description,
        f.component, f.port, NETSCAN_SOURCE, job.job_key, r.finishedAt, f.solution, f.method, f.service, f.type, f.cpe, f.host]);
      created++;
    };

    for (const h of r.hosts) {
      const deviceId = await this.deviceFor(m, tenantId, h.address, devices);
      await m.query(SQL.INSERT_HOST_SQL, [tenantId, job.id, h.address, h.name, deviceId, h.method, JSON.stringify(h.ports), r.finishedAt]);
    }
    for (const f of r.findings) {
      await upsert({
        host: f.host, port: f.port, key: netscanFindingKey(f.host, f.checkId, f.port), cve: null, name: f.title, cvss: SEVERITY_CVSS_NONE,
        severity: f.severity, description: f.evidence, component: f.cpe ?? f.service, solution: f.remediation, method: `netscan:${f.checkId}`,
        service: f.service, type: f.type, cpe: f.cpe,
      });
    }
    // CPE -> CVE through the shared matcher (vuln lane), when present.
    if (this.matcher) {
      for (const h of r.hosts) {
        for (const p of h.ports) {
          if (!p.cpe) continue;
          let matches: CveMatch[] = [];
          try {
            matches = await this.matcher.matchCpe(m, tenantId, p.cpe);
          } catch (err) {
            this.logger.warn(`CVE matching for ${p.cpe}: ${(err as Error).message}`);
          }
          for (const c of matches.slice(0, 200)) {
            if (!/^CVE-\d{4}-\d{4,}$/.test(c.cve)) continue;
            await upsert({
              host: h.address, port: p.port, key: netscanFindingKey(h.address, c.cve, p.port), cve: c.cve, name: `${c.cve}: ${c.title}`.slice(0, 500),
              cvss: typeof c.cvss === 'number' && c.cvss >= 0 && c.cvss <= 10 ? c.cvss : 0, severity: c.severity,
              description: c.description ?? `${p.product ?? p.service ?? 'service'} ${p.version ?? ''} (${p.cpe})`.trim(),
              component: p.cpe, solution: null, method: `netscan:cve`, service: p.service, type: 'vulnerability', cpe: p.cpe,
            });
            cves++;
          }
        }
      }
    }
    // Validation by rescan: only for a completed scan, only hosts it reached.
    if (r.status === 'completed') {
      for (const h of r.hosts) {
        for (const open of rows(await m.query(SQL.OPEN_HOST_FINDINGS_SQL, [tenantId, NETSCAN_SOURCE, h.address]))) {
          if (seen.has(open.finding_key)) continue;
          const check = String(open.detection_method ?? '').replace(/^netscan:/, '');
          if (check === 'cve' ? !this.matcher || job.profile !== 'standard' : !resolvableCheck(job.profile, check)) continue;
          await m.query(SQL.RESOLVE_FINDING_SQL, [tenantId, open.finding_key, r.finishedAt, job.job_key]);
          resolved++;
        }
      }
    }
    return { created, reobserved, resolved, cves };
  }
}

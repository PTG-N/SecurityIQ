/**
 * Scanner result bodies (docs/agent/WIRE.md "Network scanner"): validated
 * field by field, clipped, and filtered to the job's own approved ranges
 * before anything is stored. Dependency-free.
 */
import { createHash } from 'node:crypto';
import { Prefix, formatPrefix, parsePrefix, prefixContains } from './scan-job';

export const RESULT_MAX_BYTES = 5 * 1024 * 1024;
export const FINDING_TYPES = ['vulnerability', 'exposure', 'misconfiguration'] as const;
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export const RESULT_STATUSES = ['completed', 'partial', 'failed'] as const;
/** vulnerability.source_system of every finding this scanner produces. */
export const NETSCAN_SOURCE = 'securityiq-netscan';

export interface ResultPort {
  port: number; proto: 'tcp'; service: string | null; product: string | null; version: string | null;
  cpe: string | null; banner: string | null; tls: boolean;
}
export interface ResultHost { address: string; name: string | null; alive: boolean; method: string | null; ports: ResultPort[] }
export interface ResultFinding {
  host: string; port: number | null; type: (typeof FINDING_TYPES)[number]; checkId: string; title: string;
  severity: (typeof SEVERITIES)[number]; service: string | null; cpe: string | null; evidence: string | null; remediation: string | null;
}
export interface ParsedResult {
  status: (typeof RESULT_STATUSES)[number];
  detail: string | null;
  startedAt: Date;
  finishedAt: Date;
  hostsTried: number;
  icmp: boolean;
  hosts: ResultHost[];
  findings: ResultFinding[];
  probes: { count: number; refusedScope: number; sha256: string | null };
  refused: string[];
  /** Hosts or findings dropped because their address is outside the job's ranges. */
  outOfScope: number;
}

const CHECK_ID_RE = /^[a-z0-9][a-z0-9_.]{0,63}$/;
const CPE_RE = /^cpe:2\.3:[aho]:[A-Za-z0-9._\-~%+]+:[A-Za-z0-9._\-~%+]+:[A-Za-z0-9._\-~%+*]+(:[A-Za-z0-9._\-~%+*]+){7}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;

function str(v: unknown, max: number): string | null {
  if (typeof v !== 'string') return null;
  // Printable only: control characters are dropped, never stored.
  const s = v.replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '').slice(0, max).trim();
  return s.length ? s : null;
}

function int(v: unknown, min: number, max: number): number | null {
  return typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max ? v : null;
}

function unix(v: unknown): Date | null {
  const n = int(v, 1, 32503680000);
  return n === null ? null : new Date(n * 1000);
}

export class ResultError extends Error {}

/** Parse a result for one job. Throws ResultError for a body that cannot be used at all. */
export function parseScanResult(body: unknown, jobKey: string, approvedRanges: string[]): ParsedResult {
  if (typeof body !== 'object' || body === null || Array.isArray(body)) throw new ResultError('the result must be a JSON object');
  const b = body as Record<string, unknown>;
  if (b.job_id !== jobKey) throw new ResultError('job_id does not match the job in the path');
  const status = b.status as ParsedResult['status'];
  if (!RESULT_STATUSES.includes(status)) throw new ResultError(`status must be one of ${RESULT_STATUSES.join(', ')}`);
  const startedAt = unix(b.started_at);
  const finishedAt = unix(b.finished_at);
  if (!startedAt || !finishedAt || finishedAt < startedAt) throw new ResultError('started_at and finished_at must be Unix seconds, in order');
  if (!Array.isArray(b.hosts) || !Array.isArray(b.findings)) throw new ResultError('hosts and findings must be arrays');
  if (b.hosts.length > 65536 || b.findings.length > 200000) throw new ResultError('too many hosts or findings');

  const ranges: Prefix[] = approvedRanges.map(parsePrefix).flatMap((r) => ('prefix' in r ? [r.prefix] : []));
  const inScope = (addr: unknown): string | null => {
    if (typeof addr !== 'string') return null;
    const p = parsePrefix(addr);
    if (!('prefix' in p) || p.prefix.bits !== (p.prefix.family === 4 ? 32 : 128)) return null;
    return ranges.some((r) => prefixContains(r, p.prefix)) ? formatPrefix(p.prefix) : null;
  };

  let outOfScope = 0;
  const hosts: ResultHost[] = [];
  const hostSet = new Set<string>();
  for (const raw of b.hosts as unknown[]) {
    const h = (raw ?? {}) as Record<string, unknown>;
    const address = inScope(h.address);
    if (!address) { outOfScope++; continue; }
    if (hostSet.has(address)) continue;
    hostSet.add(address);
    const ports: ResultPort[] = [];
    for (const rp of Array.isArray(h.ports) ? (h.ports as unknown[]).slice(0, 1000) : []) {
      const p = (rp ?? {}) as Record<string, unknown>;
      const port = int(p.port, 1, 65535);
      if (port === null) continue;
      const cpe = str(p.cpe, 256);
      ports.push({
        port, proto: 'tcp', service: str(p.service, 32), product: str(p.product, 64), version: str(p.version, 64),
        cpe: cpe && CPE_RE.test(cpe) ? cpe : null, banner: str(p.banner, 200), tls: p.tls === true,
      });
    }
    hosts.push({ address, name: str(h.name, 253), alive: h.alive === true, method: str(h.method, 16), ports });
  }

  const findings: ResultFinding[] = [];
  for (const raw of b.findings as unknown[]) {
    const f = (raw ?? {}) as Record<string, unknown>;
    const host = inScope(f.host);
    if (!host) { outOfScope++; continue; }
    const checkId = typeof f.check_id === 'string' && CHECK_ID_RE.test(f.check_id) ? f.check_id : null;
    const type = FINDING_TYPES.includes(f.type as any) ? (f.type as ResultFinding['type']) : null;
    const severity = SEVERITIES.includes(f.severity as any) ? (f.severity as ResultFinding['severity']) : null;
    const title = str(f.title, 200);
    if (!checkId || !type || !severity || !title) continue;
    const cpe = str(f.cpe, 256);
    findings.push({
      host, port: f.port === undefined || f.port === null || f.port === 0 ? null : int(f.port, 1, 65535),
      type, checkId, title, severity, service: str(f.service, 32), cpe: cpe && CPE_RE.test(cpe) ? cpe : null,
      evidence: str(f.evidence, 500), remediation: str(f.remediation, 500),
    });
  }
  const pr = (typeof b.probes === 'object' && b.probes !== null ? b.probes : {}) as Record<string, unknown>;
  const sha = typeof pr.sha256 === 'string' && SHA256_RE.test(pr.sha256) ? pr.sha256 : null;
  return {
    status, detail: str(b.detail, 500), startedAt, finishedAt,
    hostsTried: int(b.hosts_tried, 0, 1 << 20) ?? hosts.length, icmp: b.icmp === true, hosts, findings,
    probes: { count: int(pr.count, 0, 2 ** 31 - 1) ?? 0, refusedScope: int(pr.refused_scope, 0, 2 ** 31 - 1) ?? 0, sha256: sha },
    refused: (Array.isArray(b.refused) ? b.refused : []).slice(0, 100).map((r) => str(r, 200)).filter((r): r is string => !!r),
    outOfScope,
  };
}

/** Stable key for one finding across scans (vulnerability.finding_key). */
export function netscanFindingKey(subject: string, checkOrCve: string, port: number | null): string {
  return `NET-${createHash('sha256').update(`netscan|${subject}|${checkOrCve}|${port ?? ''}`).digest('hex').slice(0, 16).toUpperCase()}`;
}

/** Which earlier findings a completed scan of a host can close. */
export function resolvableCheck(profile: string, checkId: string): boolean {
  if (profile === 'standard') return true;
  if (profile === 'tls-only') return checkId.startsWith('tls.');
  // web (decision 15): HTTP checks only, on the HTTP(S) ports it probes.
  if (profile === 'web') return checkId.startsWith('http.');
  return false;
}

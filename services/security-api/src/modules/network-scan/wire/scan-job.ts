/**
 * Scan jobs for the in-house network scanner (decision 14, item 1b;
 * docs/agent/WIRE.md "Network scanner", docs/agent/SCANNER.md).
 *
 * DEPENDENCY-FREE on purpose (Node's Buffer and crypto only), like
 * agent-control/wire/canonical.ts, so the golden vector can be checked with
 * `node --experimental-strip-types` and mirrors the Go scanner
 * (agent/securityiq-agent/internal/netscan/job.go) byte for byte.
 */

export const SCAN_JOB_SIGNING_DOMAIN = 'securityiq-scan-job-v1';

export const SCAN_PROFILES = ['discovery', 'standard', 'tls-only', 'web'] as const;
export type ScanProfile = (typeof SCAN_PROFILES)[number];

/** Ceilings the scanner enforces too (job.go). */
export const LIMITS = {
  maxHostsPerJob: 65536,
  maxProbesPerSecond: 2000,
  maxProbesPerHostPerSecond: 100,
  maxConcurrency: 256,
  maxTopPorts: 128,
  maxWindowMinutes: 24 * 60,
  maxTargets: 256,
  /** A dispatched job must be started within this, or it expires. */
  dispatchLifetimeSeconds: 15 * 60,
} as const;

export const DEFAULT_RATE = { max_probes_per_second: 200, max_probes_per_host_per_second: 20, max_concurrency: 64 };
export const DEFAULT_TOP_PORTS = 100;
export const DEFAULT_WINDOW_MINUTES = 240;

export interface WireScanJob {
  id: string;
  scanner_id: string;
  tenant_id: string;
  profile: ScanProfile;
  approval_ref: string;
  targets: string[];
  approved_ranges: string[];
  rate: { max_probes_per_second: number; max_probes_per_host_per_second: number; max_concurrency: number };
  top_ports: number;
  allow_anonymous_ftp: boolean;
  issued_at: number;
  expires_at: number;
  not_before: number;
  not_after: number;
  signature?: string;
}

function field(value: string): Buffer {
  const bytes = Buffer.from(value, 'utf8');
  return Buffer.concat([Buffer.from(`${bytes.length}:`, 'ascii'), bytes, Buffer.from('\n', 'ascii')]);
}

function byteOrder(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

function int(n: number): string {
  if (!Number.isInteger(n)) throw new Error(`scan job signing fields must be integers, got ${n}`);
  return String(n);
}

/**
 * The bytes the command key signs (WIRE.md "Scan job signature"):
 * domain, id, scanner_id, tenant_id, profile, approval_ref, issued_at,
 * expires_at, not_before, not_after, the three rates, top_ports,
 * allow_anonymous_ftp, then the approved ranges and the targets, each as a
 * count followed by the entries sorted by UTF-8 byte order.
 */
export function scanJobSigningBytes(j: WireScanJob): Buffer {
  const list = (xs: string[]) => {
    const s = [...xs].sort(byteOrder);
    return [field(String(s.length)), ...s.map(field)];
  };
  return Buffer.concat([
    field(SCAN_JOB_SIGNING_DOMAIN), field(j.id), field(j.scanner_id), field(j.tenant_id), field(j.profile),
    field(j.approval_ref), field(int(j.issued_at)), field(int(j.expires_at)), field(int(j.not_before)), field(int(j.not_after)),
    field(int(j.rate.max_probes_per_second)), field(int(j.rate.max_probes_per_host_per_second)), field(int(j.rate.max_concurrency)),
    field(int(j.top_ports)), field(j.allow_anonymous_ftp ? 'true' : 'false'),
    ...list(j.approved_ranges), ...list(j.targets),
  ]);
}

/** The golden vector, identical to TestScanJobSigningBytesGolden in Go. */
export const GOLDEN_SCAN_JOB: WireScanJob = {
  id: 'nsj-0001', scanner_id: 'DEV-0123456789ABCDEF', tenant_id: '11111111-2222-4333-8444-555555555555',
  profile: 'standard', approval_ref: 'approval:9f1c', targets: ['10.20.0.0/28', '10.20.0.17'],
  approved_ranges: ['10.20.0.0/24'],
  rate: { max_probes_per_second: 200, max_probes_per_host_per_second: 20, max_concurrency: 64 },
  top_ports: 100, allow_anonymous_ftp: false,
  issued_at: 1765195200, expires_at: 1765198800, not_before: 1765195200, not_after: 1765209600,
};
export const GOLDEN_SCAN_JOB_BYTES =
  '22:securityiq-scan-job-v1\n8:nsj-0001\n20:DEV-0123456789ABCDEF\n36:11111111-2222-4333-8444-555555555555\n'
  + '8:standard\n13:approval:9f1c\n10:1765195200\n10:1765198800\n10:1765195200\n10:1765209600\n'
  + '3:200\n2:20\n2:64\n3:100\n5:false\n1:1\n12:10.20.0.0/24\n1:2\n12:10.20.0.0/28\n10:10.20.0.17\n';
/** Ed25519 (seed 32 x 0x07) over GOLDEN_SCAN_JOB_BYTES, base64; pinned in Go too. */
export const GOLDEN_SCAN_JOB_SIGNATURE = 'KbBz8ghSs55BKeSt3t+8gwwmMlV7qNAPe9bYEiqvuthEVAYdWAxYOfVaIub+UkJYYZsVj2ysj+A5YArBo0j1Bw==';

// ── Addresses and ranges (mirrors internal/netscan/scope.go) ──────────────

export interface Prefix {
  family: 4 | 6;
  /** Network address (masked). */
  addr: bigint;
  bits: number;
}

function parseIPv4(s: string): bigint | null {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  let v = 0n;
  for (const p of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    v = (v << 8n) | BigInt(n);
  }
  return v;
}

function parseIPv6(s: string): { v6: bigint } | { v4: bigint } | null {
  if (!/^[0-9a-fA-F:.]+$/.test(s) || s.includes(':::')) return null;
  const m = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  let tail: number[] = [];
  let head = s;
  if (m) {
    const v4 = parseIPv4(m[2]);
    if (v4 === null) return null;
    tail = [Number(v4 >> 16n), Number(v4 & 0xffffn)];
    head = m[1].endsWith('::') ? m[1] : m[1].slice(0, -1);
  }
  const halves = head.split('::');
  if (halves.length > 2) return null;
  const groups = (x: string) => (x === '' ? [] : x.split(':'));
  const left = groups(halves[0]);
  const right = halves.length === 2 ? groups(halves[1]) : [];
  for (const g of [...left, ...right]) if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
  const total = left.length + right.length + tail.length;
  if (halves.length === 1 ? total !== 8 : total > 7) return null;
  const words = [...left.map((g) => parseInt(g, 16)), ...Array(8 - total).fill(0), ...right.map((g) => parseInt(g, 16)), ...tail];
  let v = 0n;
  for (const w of words) v = (v << 16n) | BigInt(w);
  if (v >> 32n === 0xffffn) return { v4: v & 0xffffffffn }; // ::ffff:a.b.c.d
  return { v6: v };
}

function mask(addr: bigint, bits: number, width: number): bigint {
  const hostBits = BigInt(width - bits);
  return (addr >> hostBits) << hostBits;
}

export function formatPrefix(p: Prefix, single = true): string {
  const width = p.family === 4 ? 32 : 128;
  let a: string;
  if (p.family === 4) {
    a = [24n, 16n, 8n, 0n].map((s) => String((p.addr >> s) & 0xffn)).join('.');
  } else {
    const words = Array.from({ length: 8 }, (_, i) => Number((p.addr >> BigInt(112 - 16 * i)) & 0xffffn));
    // Longest run of zero words (length >= 2) becomes '::', as Go's netip.
    let best = -1; let bestLen = 0;
    for (let i = 0; i < 8;) {
      if (words[i] !== 0) { i++; continue; }
      let j = i; while (j < 8 && words[j] === 0) j++;
      if (j - i > bestLen && j - i >= 2) { best = i; bestLen = j - i; }
      i = j;
    }
    const hex = words.map((w) => w.toString(16));
    a = best < 0 ? hex.join(':') : `${hex.slice(0, best).join(':')}::${hex.slice(best + bestLen).join(':')}`;
  }
  return single && p.bits === width ? a : `${a}/${p.bits}`;
}

/** An address or a CIDR range, masked; refusals as in the Go scanner. */
export function parsePrefix(raw: string): { prefix: Prefix } | { error: string } {
  const s = String(raw ?? '').trim();
  if (!s || s.length > 64) return { error: 'empty or overlong address' };
  if (s.includes('%')) return { error: `${s}: zoned addresses are not allowed` };
  const [addrPart, bitsPart, extra] = s.split('/');
  if (extra !== undefined) return { error: `${s} is not a CIDR range` };
  let family: 4 | 6; let addr: bigint;
  const v4 = parseIPv4(addrPart);
  if (v4 !== null) { family = 4; addr = v4; } else {
    const v6 = parseIPv6(addrPart);
    if (!v6) return { error: `${s} is not an address or CIDR range` };
    if ('v4' in v6) { family = 4; addr = v6.v4; } else { family = 6; addr = v6.v6; }
  }
  const width = family === 4 ? 32 : 128;
  let bits = width;
  if (bitsPart !== undefined) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(bitsPart)) return { error: `${s} is not a CIDR range` };
    bits = Number(bitsPart);
    if (v4 === null && family === 4) bits -= 96; // ::ffff:a.b.c.d/120
    if (bits < 0 || bits > width) return { error: `${s} is not a CIDR range` };
  }
  addr = mask(addr, bits, width);
  if (bits === 0) return { error: `${s} covers every address` };
  if (family === 4 && bits < 8) return { error: `${s} is wider than a /8` };
  if (family === 6 && bits < 112) return { error: `${s}: IPv6 ranges must be /112 or narrower` };
  const first = family === 4 ? addr >> 24n : addr >> 120n;
  if (addr === 0n || (family === 4 && first >= 224n) || (family === 6 && first === 0xffn)) {
    return { error: `${s} is not a unicast range` };
  }
  return { prefix: { family, addr, bits } };
}

export function prefixContains(outer: Prefix, inner: Prefix): boolean {
  if (outer.family !== inner.family || outer.bits > inner.bits) return false;
  const width = outer.family === 4 ? 32 : 128;
  return mask(inner.addr, outer.bits, width) === outer.addr;
}

export function hostCount(p: Prefix): number {
  const free = (p.family === 4 ? 32 : 128) - p.bits;
  return free >= 31 ? LIMITS.maxHostsPerJob + 1 : 2 ** free;
}

const HOSTNAME_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/i;

export type Target = { raw: string; prefix: Prefix } | { raw: string; name: string };

/** A CIDR, an address or a DNS name; canonical form in `raw`. */
export function parseTarget(raw: string): { target: Target } | { error: string } {
  const s = String(raw ?? '').trim();
  if (!s || s.length > 253) return { error: 'empty or overlong target' };
  const p = parsePrefix(s);
  if ('prefix' in p) return { target: { raw: formatPrefix(p.prefix), prefix: p.prefix } };
  if (/[/:]/.test(s) || /^[0-9.]+$/.test(s)) return { error: p.error };
  if (!HOSTNAME_RE.test(s)) return { error: `${s} is neither an address, a range nor a host name` };
  return { target: { raw: s.toLowerCase(), name: s.toLowerCase() } };
}

export interface ScopeCheck {
  targets: string[];
  /** The approved ranges that contain at least one target (signed into the job). */
  approvedRanges: string[];
  hosts: number;
  errors: string[];
}

/**
 * Every target must lie inside one active approved range (names are
 * resolved and checked by the scanner at scan time; they still need a
 * range for their addresses). When the scanner's own --allow list is known,
 * every target range must also lie inside it.
 */
export function checkScope(rawTargets: unknown, activeRanges: string[], scannerAllow: string[] | null): ScopeCheck {
  const out: ScopeCheck = { targets: [], approvedRanges: [], hosts: 0, errors: [] };
  const ranges = activeRanges.map(parsePrefix).flatMap((r) => ('prefix' in r ? [r.prefix] : []));
  const allow = scannerAllow?.map(parsePrefix).flatMap((r) => ('prefix' in r ? [r.prefix] : [])) ?? null;
  if (!Array.isArray(rawTargets) || rawTargets.length === 0) {
    out.errors.push('targets: give 1 or more CIDR ranges, addresses or host names');
    return out;
  }
  if (rawTargets.length > LIMITS.maxTargets) out.errors.push(`targets: at most ${LIMITS.maxTargets}`);
  if (ranges.length === 0) out.errors.push('no approved scan range: an administrator must approve a range first');
  const used = new Set<string>();
  const seen = new Set<string>();
  for (const raw of rawTargets) {
    if (typeof raw !== 'string') { out.errors.push('targets must be strings'); continue; }
    const t = parseTarget(raw);
    if ('error' in t) { out.errors.push(t.error); continue; }
    if (seen.has(t.target.raw)) continue;
    seen.add(t.target.raw);
    if ('prefix' in t.target) {
      const inside = ranges.filter((r) => prefixContains(r, (t.target as { prefix: Prefix }).prefix));
      if (inside.length === 0) { out.errors.push(`${t.target.raw} is outside every approved scan range`); continue; }
      if (allow && !allow.some((a) => prefixContains(a, (t.target as { prefix: Prefix }).prefix))) {
        out.errors.push(`${t.target.raw} is outside the scanner's own --allow list`);
        continue;
      }
      inside.forEach((r) => used.add(formatPrefix(r, false)));
      out.hosts += hostCount(t.target.prefix);
    } else {
      // A name: every approved range goes into the job; the scanner checks
      // each resolved address against them.
      ranges.forEach((r) => used.add(formatPrefix(r, false)));
      out.hosts += 1;
    }
    out.targets.push(t.target.raw);
  }
  if (out.hosts > LIMITS.maxHostsPerJob) out.errors.push(`the targets cover more than ${LIMITS.maxHostsPerJob} addresses`);
  out.approvedRanges = [...used].sort(byteOrder);
  return out;
}

export interface JobSettings {
  profile: ScanProfile;
  rate: WireScanJob['rate'];
  topPorts: number;
  allowAnonymousFtp: boolean;
  windowMinutes: number;
}

/** Profile, rates, top ports and window from an operator request. */
export function parseJobSettings(body: Record<string, unknown>): { settings: JobSettings } | { errors: string[] } {
  const errors: string[] = [];
  const profile = (body.profile ?? 'standard') as ScanProfile;
  if (!SCAN_PROFILES.includes(profile)) errors.push(`profile must be one of ${SCAN_PROFILES.join(', ')}`);
  const num = (v: unknown, dflt: number, min: number, max: number, name: string) => {
    if (v === undefined || v === null) return dflt;
    const n = Number(v);
    if (!Number.isInteger(n) || n < min || n > max) { errors.push(`${name} must be a whole number ${min}..${max}`); return dflt; }
    return n;
  };
  const r = (typeof body.rate === 'object' && body.rate !== null ? body.rate : {}) as Record<string, unknown>;
  const rate = {
    max_probes_per_second: num(r.max_probes_per_second, DEFAULT_RATE.max_probes_per_second, 1, LIMITS.maxProbesPerSecond, 'rate.max_probes_per_second'),
    max_probes_per_host_per_second: num(r.max_probes_per_host_per_second, DEFAULT_RATE.max_probes_per_host_per_second, 1, LIMITS.maxProbesPerHostPerSecond, 'rate.max_probes_per_host_per_second'),
    max_concurrency: num(r.max_concurrency, DEFAULT_RATE.max_concurrency, 1, LIMITS.maxConcurrency, 'rate.max_concurrency'),
  };
  if (rate.max_probes_per_host_per_second > rate.max_probes_per_second) errors.push('the per-host rate cannot be above the global rate');
  const topPorts = num(body.top_ports, DEFAULT_TOP_PORTS, 1, LIMITS.maxTopPorts, 'top_ports');
  const windowMinutes = num(body.window_minutes, DEFAULT_WINDOW_MINUTES, 15, LIMITS.maxWindowMinutes, 'window_minutes');
  const allowAnonymousFtp = body.allow_anonymous_ftp === true;
  if (body.allow_anonymous_ftp !== undefined && typeof body.allow_anonymous_ftp !== 'boolean') errors.push('allow_anonymous_ftp must be true or false');
  if (allowAnonymousFtp && profile !== 'standard') errors.push('anonymous FTP login is only part of the standard profile');
  if (errors.length) return { errors };
  return { settings: { profile, rate, topPorts, allowAnonymousFtp, windowMinutes } };
}

/** The wire id of a job: `nsj-` and 24 lowercase hex characters. */
export const JOB_KEY_RE = /^nsj-[0-9a-f]{24}$/;

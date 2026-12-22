import { isIP } from 'node:net';

/**
 * Indicator types, normalisation and type inference. Pure functions: the
 * same rules apply to manual indicators, feed rows and lookups, so a value
 * stored from a feed and a value seen in an agent event compare equal.
 */
// `cidr` (lane ti, THREAT-INTEL.md 1.3): an IPv4 block of /8 or longer or an
// IPv6 block of /16 or longer, canonical (host bits zero).
export const INDICATOR_TYPES = ['sha256', 'sha1', 'md5', 'domain', 'ipv4', 'ipv6', 'url', 'cidr'] as const;
export type IndicatorType = (typeof INDICATOR_TYPES)[number];
export const HASH_TYPES: IndicatorType[] = ['sha256', 'sha1', 'md5'];

const HEX = { sha256: /^[0-9a-f]{64}$/, sha1: /^[0-9a-f]{40}$/, md5: /^[0-9a-f]{32}$/ } as const;
const DOMAIN_RE = /^(?=.{1,253}$)(?!-)([a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{0,62}$/;

/** Infer the type of a raw value, or null when it is none of ours. */
export function inferType(raw: string): IndicatorType | null {
  const v = raw.trim();
  const l = v.toLowerCase();
  if (HEX.sha256.test(l)) return 'sha256';
  if (HEX.sha1.test(l)) return 'sha1';
  if (HEX.md5.test(l)) return 'md5';
  if (/^https?:\/\//i.test(v)) return 'url';
  if (v.includes('/')) { try { normaliseCidr(v); return 'cidr'; } catch { return null; } }
  const ip = isIP(v);
  if (ip === 4) return 'ipv4';
  if (ip === 6) return 'ipv6';
  if (DOMAIN_RE.test(l.replace(/\.$/, ''))) return 'domain';
  return null;
}

/**
 * Normalise a value of a declared type. Throws with a plain reason when the
 * value is not valid for the type; never guesses another type.
 */
export function normalise(type: IndicatorType, raw: string): string {
  if (typeof raw !== 'string') throw new Error('value must be a string');
  let v = raw.trim();
  // Feeds often "defang" values; undo the common forms.
  v = v.replace(/\[\.\]/g, '.').replace(/^hxxp/i, 'http');
  switch (type) {
    case 'sha256': case 'sha1': case 'md5': {
      const l = v.toLowerCase();
      if (!HEX[type].test(l)) throw new Error(`not a ${type} hash`);
      return l;
    }
    case 'ipv4':
      if (isIP(v) !== 4) throw new Error('not an IPv4 address');
      return v.split('.').map((o) => String(Number(o))).join('.');
    case 'ipv6':
      if (isIP(v) !== 6) throw new Error('not an IPv6 address');
      return v.toLowerCase();
    case 'domain': {
      const l = v.toLowerCase().replace(/\.$/, '');
      if (!DOMAIN_RE.test(l)) throw new Error('not a domain name');
      return l;
    }
    case 'cidr':
      return normaliseCidr(v);
    case 'url': {
      let u: URL;
      try { u = new URL(v); } catch { throw new Error('not a URL'); }
      if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('URL must be http or https');
      if (v.length > 2048) throw new Error('URL longer than 2048 characters');
      u.hash = '';
      return u.toString();
    }
    default:
      throw new Error(`unknown indicator type ${String(type)}`);
  }
}

/** The domain of a URL, for matching URL indicators' hosts against DNS. */
export function urlHost(url: string): string | null {
  try { return new URL(url).hostname.toLowerCase(); } catch { return null; }
}

/** Default severity from confidence when a source gives none. */
export function severityFor(confidence: number): 'critical' | 'high' | 'medium' | 'low' {
  if (confidence >= 90) return 'high';
  if (confidence >= 70) return 'medium';
  return 'low';
}

/** Reputation verdict. We never say "clean": absence of intel is "unknown". */
export function verdict(indicators: Array<{ active: boolean; confidence: number; expired: boolean }>): 'malicious' | 'suspicious' | 'unknown' {
  const live = indicators.filter((i) => i.active && !i.expired);
  if (live.some((i) => i.confidence >= 70)) return 'malicious';
  if (live.length) return 'suspicious';
  return 'unknown';
}

/** IPv4 or IPv6 address to bytes (4 or 16), or null. */
export function ipBytes(ip: string): number[] | null {
  const kind = isIP(ip);
  if (kind === 4) return ip.split('.').map(Number);
  if (kind !== 6) return null;
  let s = ip.toLowerCase();
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  let tail: number[] = [];
  if (v4) { tail = v4[1].split('.').map(Number); s = s.slice(0, -v4[1].length) + '0:0'; }
  const [head, rest] = s.split('::');
  const h = head ? head.split(':') : [];
  const r = rest !== undefined && rest !== '' ? rest.split(':') : [];
  const groups = rest === undefined ? h : [...h, ...Array(8 - h.length - r.length).fill('0'), ...r];
  const out: number[] = [];
  for (const g of groups) { const n = parseInt(g || '0', 16); out.push(n >> 8, n & 255); }
  if (v4) out.splice(12, 4, ...tail);
  return out.length === 16 ? out : null;
}

function bytesToIp(b: number[]): string {
  if (b.length === 4) return b.join('.');
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) groups.push(((b[i] << 8) | b[i + 1]).toString(16));
  // Compress the longest run of zero groups (RFC 5952).
  let best = -1; let bestLen = 0;
  for (let i = 0; i < 8;) {
    if (groups[i] !== '0') { i++; continue; }
    let j = i; while (j < 8 && groups[j] === '0') j++;
    if (j - i > bestLen && j - i > 1) { best = i; bestLen = j - i; }
    i = j;
  }
  if (best < 0) return groups.join(':');
  return `${groups.slice(0, best).join(':')}::${groups.slice(best + bestLen).join(':')}`;
}

/** Canonical CIDR block: lowercase, host bits zero, not wider than /8 (v4) or /16 (v6). */
export function normaliseCidr(raw: string): string {
  const m = /^([0-9a-fA-F:.]+)\/(\d{1,3})$/.exec(raw.trim());
  if (!m) throw new Error('not a CIDR block');
  const b = ipBytes(m[1]);
  const bits = Number(m[2]);
  if (!b) throw new Error('not a CIDR block');
  const max = b.length * 8;
  if (bits > max) throw new Error('prefix length out of range');
  if ((b.length === 4 && bits < 8) || (b.length === 16 && bits < 16)) throw new Error('CIDR block wider than allowed (IPv4 /8, IPv6 /16)');
  for (let i = 0; i < b.length; i++) {
    const keep = Math.max(0, Math.min(8, bits - i * 8));
    const mask = keep === 0 ? 0 : (0xff << (8 - keep)) & 0xff;
    if ((b[i] & ~mask & 0xff) !== 0) throw new Error('CIDR block has host bits set');
  }
  return `${bytesToIp(b)}/${bits}`;
}

/** Whether ip lies in the canonical block cidr. */
export function cidrContains(cidr: string, ip: string): boolean {
  const [net, len] = cidr.split('/');
  const a = ipBytes(net); const b = ipBytes(ip);
  if (!a || !b || a.length !== b.length) return false;
  const bits = Number(len);
  for (let i = 0; i < a.length; i++) {
    const keep = Math.max(0, Math.min(8, bits - i * 8));
    const mask = keep === 0 ? 0 : (0xff << (8 - keep)) & 0xff;
    if ((a[i] & mask) !== (b[i] & mask)) return false;
  }
  return true;
}

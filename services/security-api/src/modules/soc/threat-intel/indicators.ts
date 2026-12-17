import { isIP } from 'node:net';

/**
 * Indicator types, normalisation and type inference. Pure functions: the
 * same rules apply to manual indicators, feed rows and lookups, so a value
 * stored from a feed and a value seen in an agent event compare equal.
 */
export const INDICATOR_TYPES = ['sha256', 'sha1', 'md5', 'domain', 'ipv4', 'ipv6', 'url'] as const;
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

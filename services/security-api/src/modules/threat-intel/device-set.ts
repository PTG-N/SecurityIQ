import { createHash } from 'node:crypto';

/**
 * The indicator-set artefact (ARTIFACT_KIND_INDICATOR_SET, format
 * securityiq.indicator-set/v1; docs/agent/CONTRACTS.md "Indicator set").
 * Dependency-free: the encoder the server publishes with, mirrored by the
 * agent's internal/tiset parser (same caps, same rules).
 */

export const INDICATOR_SET_KIND = 'ARTIFACT_KIND_INDICATOR_SET';
export const INDICATOR_SET_FORMAT = 'securityiq.indicator-set/v1';
export const LAYER_MODES = ['off', 'audit', 'block'] as const;
export type LayerMode = (typeof LAYER_MODES)[number];
export interface Layer { mode: LayerMode; min_confidence: number }
export interface Layers { hash: Layer; domain: Layer; ip: Layer }

/** Agent caps (internal/tiset): a set over any of them is refused on the device. */
export const AGENT_CAPS = { sha256: 500_000, sha1: 100_000, md5: 100_000, domain: 200_000, ip: 100_000, allow: 10_000, bytes: 48 * 1024 * 1024 };

export const LINE_TYPES = ['sha256', 'sha1', 'md5', 'domain', 'ip', 'allow-sha256', 'allow-sha1', 'allow-md5', 'allow-domain', 'allow-ip'] as const;
export type LineType = (typeof LINE_TYPES)[number];
export interface SetEntry { type: LineType; value: string; score?: number }

const HEX: Record<string, RegExp> = { sha256: /^[0-9a-f]{64}$/, sha1: /^[0-9a-f]{40}$/, md5: /^[0-9a-f]{32}$/ };
const LABEL = /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/;

/** The device's domain rule (tiset.ValidDomain): lowercase, at least two labels. */
export function deviceDomain(d: string): boolean {
  if (!d || d.length > 253 || !d.includes('.')) return false;
  return d.split('.').every((l) => LABEL.test(l));
}

/** Whether a value is acceptable on the device for its line type. */
export function deviceValue(type: LineType, v: string): boolean {
  const base = type.replace(/^allow-/, '');
  if (HEX[base]) return HEX[base].test(v);
  if (base === 'domain') return deviceDomain(v);
  if (base === 'ip') return v.length <= 64 && !/\s/.test(v);
  return false;
}

/** Map a store indicator type to a set line type (null: not pushed, e.g. URLs). */
export function lineType(storeType: string, allow = false): LineType | null {
  const t = storeType === 'ipv4' || storeType === 'ipv6' || storeType === 'cidr' ? 'ip'
    : ['sha256', 'sha1', 'md5', 'domain'].includes(storeType) ? storeType : null;
  if (!t) return null;
  return (allow ? `allow-${t}` : t) as LineType;
}

/** Hash of what the devices would enforce, without version or time: equal means "unchanged". */
export function contentHash(layers: Layers, entries: SetEntry[]): string {
  const h = createHash('sha256');
  h.update(JSON.stringify(layers));
  const sorted = entries.map((e) => `${e.type} ${e.value} ${e.score ?? ''}`).sort();
  for (const l of sorted) h.update(`${l}\n`);
  return h.digest('hex');
}

/** Encode a set. Throws when an entry would make the device refuse it. */
export function encodeSet(version: string, issuedAt: Date, layers: Layers, entries: SetEntry[]): Buffer {
  const counts: Record<string, number> = {};
  const lines: string[] = [];
  for (const e of entries) {
    if (!LINE_TYPES.includes(e.type)) throw new Error(`unknown line type ${e.type}`);
    if (!deviceValue(e.type, e.value)) throw new Error(`${e.type} value ${e.value.slice(0, 80)} is not valid on the device`);
    counts[e.type] = (counts[e.type] ?? 0) + 1;
    if (e.type.startsWith('allow-')) lines.push(`${e.type} ${e.value}`);
    else {
      const s = Math.round(e.score ?? 0);
      if (!(s >= 0 && s <= 100)) throw new Error('score must be 0-100');
      lines.push(`${e.type} ${e.value} ${s}`);
    }
  }
  for (const [t, cap] of [['sha256', AGENT_CAPS.sha256], ['sha1', AGENT_CAPS.sha1], ['md5', AGENT_CAPS.md5], ['domain', AGENT_CAPS.domain], ['ip', AGENT_CAPS.ip]] as const) {
    if ((counts[t] ?? 0) > cap) throw new Error(`more than ${cap} ${t} entries`);
  }
  for (const t of LINE_TYPES.filter((x) => x.startsWith('allow-'))) if ((counts[t] ?? 0) > AGENT_CAPS.allow) throw new Error(`more than ${AGENT_CAPS.allow} ${t} entries`);
  const header = { version, issued_at: issuedAt.toISOString().replace(/\.\d{3}Z$/, 'Z'), layers, counts };
  const body = Buffer.from(`${INDICATOR_SET_FORMAT}\n${JSON.stringify(header)}\n${lines.join('\n')}${lines.length ? '\n' : ''}`, 'utf8');
  if (body.length > AGENT_CAPS.bytes) throw new Error(`indicator set larger than ${AGENT_CAPS.bytes} bytes`);
  return body;
}

/** A dotted numeric version that is strictly greater than `last` (SR-07 ordering). */
export function nextVersion(last: string | null, now = Date.now()): string {
  let n = now;
  const prev = last && /^1\.(\d{1,18})$/.exec(last);
  if (prev && Number(prev[1]) >= n) n = Number(prev[1]) + 1;
  return `1.${n}`;
}

/**
 * Score 0–100 (THREAT-INTEL.md 2.3): confidence × source weight × age
 * factor + sighting bonus. Age factor 1.0 for 7 days after the source last
 * listed the value, then linear down to 0.5 at valid_until.
 */
export function score(i: { confidence: number; weight: number; listedAt: Date; validUntil: Date | null; sightingDevices: number }, now = new Date()): number {
  const week = 7 * 86400_000;
  const age = now.getTime() - i.listedAt.getTime();
  let factor = 1;
  if (age > week && i.validUntil) {
    const span = Math.max(1, i.validUntil.getTime() - i.listedAt.getTime() - week);
    factor = Math.max(0.5, 1 - 0.5 * ((age - week) / span));
  }
  const bonus = Math.min(15, 5 * Math.max(0, i.sightingDevices));
  return Math.max(0, Math.min(100, Math.round(i.confidence * i.weight * factor + bonus)));
}

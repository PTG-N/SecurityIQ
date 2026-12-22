import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { builtinFeed } from '../../threat-intel/catalogue';
import { INDICATOR_TYPES, IndicatorType, normalise } from './indicators';
import { TLPS, Tlp } from '../util';

/**
 * Threat-intelligence feed files: parsing and signed offline bundles.
 *
 * Feeds are DATA files (CSV, one value per line, or a STIX 2.1 bundle).
 * Nothing here runs a tool or calls a platform API. Parsing is bounded and
 * strict: a row that does not validate is counted as rejected, never
 * guessed at.
 */

// `builtin` (lane ti): the importing server applies the named built-in feed's
// own parser (modules/threat-intel/parsers.ts).
export const FEED_FORMATS = ['csv', 'plain', 'stix2', 'builtin'] as const;
export type FeedFormat = (typeof FEED_FORMATS)[number];
export const BUNDLE_FORMAT = 'securityiq.ti-bundle/v1';
export const MAX_FEED_BYTES = 64 * 1024 * 1024;
export const MAX_ROWS_PER_FILE = 500_000;

export interface ParsedIndicator {
  type: IndicatorType;
  value: string;
  confidence?: number;
  tlp?: Tlp;
  severity?: string;
  description?: string;
  validUntil?: Date;
  tags?: string[];
  campaign?: string;
  actor?: string;
  externalId?: string;
}
export interface ParsedEntity { name: string; aliases: string[]; description?: string; externalId?: string; actor?: string; motivation?: string; sophistication?: string; firstSeen?: Date; lastSeen?: Date }
export interface ParsedFeed { indicators: ParsedIndicator[]; campaigns: ParsedEntity[]; actors: ParsedEntity[]; rejected: number; rejectReasons: string[] }

export interface FeedDefaults { type?: IndicatorType; confidence?: number; tlp?: Tlp }

const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
const clampConf = (v: unknown): number | undefined => {
  if (v === undefined || v === null || v === '') return undefined;
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 && n <= 100 ? Math.round(n) : undefined;
};
const asTlp = (v: unknown): Tlp | undefined => {
  if (typeof v !== 'string') return undefined;
  const t = v.trim().toLowerCase().replace(/^tlp:/, '').replace('white', 'clear');
  return (TLPS as readonly string[]).includes(t) ? (t as Tlp) : undefined;
};
const asDate = (v: unknown): Date | undefined => {
  if (typeof v !== 'string' || !v.trim()) return undefined;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? undefined : d;
};

function empty(): ParsedFeed { return { indicators: [], campaigns: [], actors: [], rejected: 0, rejectReasons: [] }; }
function reject(out: ParsedFeed, why: string) {
  out.rejected += 1;
  if (out.rejectReasons.length < 20) out.rejectReasons.push(why.slice(0, 200));
}

/** Split one CSV line (RFC 4180 quotes; no multi-line fields). */
export function csvSplit(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let q = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) {
      if (c === '"' && line[i + 1] === '"') { cur += '"'; i++; }
      else if (c === '"') q = false;
      else cur += c;
    } else if (c === '"') q = true;
    else if (c === ',') { out.push(cur); cur = ''; }
    else cur += c;
  }
  out.push(cur);
  return out.map((s) => s.trim());
}

/**
 * CSV with a header row. Required columns: `value`, and `type` unless the
 * feed declares one. Optional: confidence, tlp, severity, description,
 * valid_until, tags (separated by `;`), campaign, actor.
 */
export function parseCsv(text: string, d: FeedDefaults): ParsedFeed {
  const out = empty();
  const lines = text.split(/\r?\n/).filter((l) => l.trim() && !l.trimStart().startsWith('#'));
  if (!lines.length) return out;
  const header = csvSplit(lines[0]).map((h) => h.toLowerCase());
  const col = (n: string) => header.indexOf(n);
  if (col('value') < 0) throw new Error('CSV feed has no "value" column');
  if (col('type') < 0 && !d.type) throw new Error('CSV feed has no "type" column and the feed declares no type');
  for (const line of lines.slice(1, MAX_ROWS_PER_FILE + 1)) {
    const f = csvSplit(line);
    const get = (n: string) => (col(n) >= 0 ? f[col(n)] : undefined);
    const type = (get('type')?.toLowerCase() || d.type) as IndicatorType;
    if (!INDICATOR_TYPES.includes(type)) { reject(out, `unknown type ${type}`); continue; }
    try {
      const sev = get('severity')?.toLowerCase();
      out.indicators.push({
        type, value: normalise(type, get('value') ?? ''),
        confidence: clampConf(get('confidence')), tlp: asTlp(get('tlp')),
        severity: sev && SEVS.includes(sev) ? sev : undefined,
        description: get('description')?.slice(0, 2000) || undefined,
        validUntil: asDate(get('valid_until')),
        tags: get('tags') ? get('tags')!.split(';').map((t) => t.trim().toLowerCase()).filter((t) => /^[a-z0-9][a-z0-9:._ -]{0,39}$/.test(t)).slice(0, 20) : undefined,
        campaign: get('campaign')?.slice(0, 200) || undefined,
        actor: get('actor')?.slice(0, 200) || undefined,
      });
    } catch (err) { reject(out, `${(err as Error).message}: ${(get('value') ?? '').slice(0, 80)}`); }
  }
  return out;
}

/** One value per line; the feed declares the type. */
export function parsePlain(text: string, d: FeedDefaults): ParsedFeed {
  if (!d.type) throw new Error('a plain feed must declare its indicator type');
  const out = empty();
  for (const raw of text.split(/\r?\n/).slice(0, MAX_ROWS_PER_FILE)) {
    const line = raw.replace(/[#;].*$/, '').trim();
    if (!line) continue;
    try { out.indicators.push({ type: d.type, value: normalise(d.type, line.split(/\s+/)[0]) }); }
    catch (err) { reject(out, `${(err as Error).message}: ${line.slice(0, 80)}`); }
  }
  return out;
}

const STIX_TERM = /\[\s*(file:hashes\.(?:'SHA-256'|'SHA256'|SHA256|'SHA-1'|'SHA1'|SHA1|'MD5'|MD5)|domain-name:value|ipv4-addr:value|ipv6-addr:value|url:value)\s*=\s*'((?:[^'\\]|\\.){1,2048})'\s*\]/g;

/** The (type, value) pairs of a simple STIX pattern, or null when it is not simple. */
export function stixPattern(pattern: string): Array<{ type: IndicatorType; value: string }> | null {
  if (typeof pattern !== 'string' || pattern.length > 20000) return null;
  const terms: Array<{ type: IndicatorType; value: string }> = [];
  const rest = pattern.replace(STIX_TERM, (_m, path: string, val: string) => {
    const v = val.replace(/\\(.)/g, '$1');
    let type: IndicatorType;
    if (path.startsWith('file:hashes')) {
      const h = path.toUpperCase();
      type = h.includes('256') ? 'sha256' : h.includes('MD5') ? 'md5' : 'sha1';
    } else if (path.startsWith('domain-name')) type = 'domain';
    else if (path.startsWith('ipv4')) type = 'ipv4';
    else if (path.startsWith('ipv6')) type = 'ipv6';
    else type = 'url';
    terms.push({ type, value: v });
    return ' ';
  });
  // Only equality terms joined by OR are understood; anything else is refused.
  if (!terms.length || rest.replace(/\bOR\b/g, '').trim() !== '') return null;
  return terms;
}

/** A STIX 2.1 bundle: indicators, campaigns, threat actors / intrusion sets. */
export function parseStix(text: string, d: FeedDefaults): ParsedFeed {
  const out = empty();
  let doc: any;
  try { doc = JSON.parse(text); } catch { throw new Error('STIX feed is not JSON'); }
  if (doc?.type !== 'bundle' || !Array.isArray(doc.objects)) throw new Error('STIX feed is not a bundle');
  const objs: any[] = doc.objects.slice(0, MAX_ROWS_PER_FILE);
  const byId = new Map<string, any>(objs.filter((o) => typeof o?.id === 'string').map((o) => [o.id, o]));
  const name = (o: any) => (typeof o?.name === 'string' ? o.name.trim().slice(0, 200) : '');
  const indicates = new Map<string, { campaign?: string; actor?: string }>();
  const campaignActor = new Map<string, string>();
  for (const r of objs.filter((o) => o?.type === 'relationship')) {
    const src = byId.get(r.source_ref);
    const tgt = byId.get(r.target_ref);
    if (!src || !tgt) continue;
    if (r.relationship_type === 'indicates' && src.type === 'indicator') {
      const cur = indicates.get(src.id) ?? {};
      if (tgt.type === 'campaign') cur.campaign = name(tgt);
      if (tgt.type === 'threat-actor' || tgt.type === 'intrusion-set') cur.actor = name(tgt);
      indicates.set(src.id, cur);
    }
    if (r.relationship_type === 'attributed-to' && src.type === 'campaign' && (tgt.type === 'threat-actor' || tgt.type === 'intrusion-set')) {
      campaignActor.set(name(src), name(tgt));
    }
  }
  for (const o of objs) {
    if ((o?.type === 'threat-actor' || o?.type === 'intrusion-set') && name(o).length >= 2) {
      out.actors.push({ name: name(o), aliases: Array.isArray(o.aliases) ? o.aliases.filter((a: unknown) => typeof a === 'string').slice(0, 20) : [],
        description: typeof o.description === 'string' ? o.description.slice(0, 4000) : undefined, externalId: o.id,
        motivation: typeof o.primary_motivation === 'string' ? o.primary_motivation.slice(0, 100) : undefined,
        sophistication: typeof o.sophistication === 'string' ? o.sophistication.slice(0, 100) : undefined,
        firstSeen: asDate(o.first_seen), lastSeen: asDate(o.last_seen) });
    }
    if (o?.type === 'campaign' && name(o).length >= 2) {
      out.campaigns.push({ name: name(o), aliases: Array.isArray(o.aliases) ? o.aliases.filter((a: unknown) => typeof a === 'string').slice(0, 20) : [],
        description: typeof o.description === 'string' ? o.description.slice(0, 4000) : undefined, externalId: o.id,
        actor: campaignActor.get(name(o)), firstSeen: asDate(o.first_seen), lastSeen: asDate(o.last_seen) });
    }
  }
  for (const o of objs.filter((x) => x?.type === 'indicator')) {
    if (o.revoked === true) continue;
    if (o.pattern_type && o.pattern_type !== 'stix') { reject(out, `${o.id}: pattern_type ${o.pattern_type} not supported`); continue; }
    const terms = stixPattern(o.pattern);
    if (!terms) { reject(out, `${o.id}: only equality patterns on hashes, domains, IPs and URLs are supported`); continue; }
    const tlpMark = Array.isArray(o.object_marking_refs) ? o.object_marking_refs.map((m: string) => byId.get(m)?.name ?? byId.get(m)?.definition?.tlp).find((x: unknown) => asTlp(x)) : undefined;
    const rel = indicates.get(o.id) ?? {};
    for (const t of terms) {
      try {
        out.indicators.push({ type: t.type, value: normalise(t.type, t.value), confidence: clampConf(o.confidence) ?? d.confidence,
          tlp: asTlp(tlpMark), description: typeof o.description === 'string' ? o.description.slice(0, 2000) : (typeof o.name === 'string' ? o.name.slice(0, 2000) : undefined),
          validUntil: asDate(o.valid_until), externalId: o.id, campaign: rel.campaign || undefined, actor: rel.actor || undefined,
          tags: Array.isArray(o.labels) ? o.labels.filter((l: unknown) => typeof l === 'string' && /^[a-z0-9][a-z0-9:._ -]{0,39}$/i.test(l)).map((l: string) => l.toLowerCase()).slice(0, 20) : undefined });
      } catch (err) { reject(out, `${o.id}: ${(err as Error).message}`); }
    }
  }
  return out;
}

export function parseFeed(format: FeedFormat, data: Buffer, d: FeedDefaults): ParsedFeed {
  if (data.length > MAX_FEED_BYTES) throw new Error(`feed file larger than ${MAX_FEED_BYTES} bytes`);
  const text = data.toString('utf8');
  if (format === 'csv') return parseCsv(text, d);
  if (format === 'plain') return parsePlain(text, d);
  if (format === 'stix2') return parseStix(text, d);
  if (format === 'builtin') throw new Error('a builtin file is parsed by its feed\'s own parser');
  throw new Error(`unknown feed format ${String(format)}`);
}

// ── Signed offline bundles ───────────────────────────────────────────────────

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
export const sha256hex = (b: Buffer) => createHash('sha256').update(b).digest('hex');

/** A raw 32-byte Ed25519 public key (base64), or throws. */
export function parsePublicKey(b64: string): { raw: Buffer; keyId: string } {
  if (typeof b64 !== 'string' || !/^[A-Za-z0-9+/=]{40,64}$/.test(b64.trim())) throw new Error('public key must be base64');
  const raw = Buffer.from(b64.trim(), 'base64');
  if (raw.length !== 32) throw new Error('public key must be a raw 32-byte Ed25519 key');
  return { raw, keyId: sha256hex(raw).slice(0, 16) };
}

export function verifyEd25519(raw: Buffer, data: Buffer, sig: Buffer): boolean {
  if (sig.length !== 64) return false;
  try {
    const key = createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw]), format: 'der', type: 'spki' });
    return cryptoVerify(null, data, key, sig);
  } catch { return false; }
}

export interface BundleFileEntry {
  path: string; feed: string; name?: string; format: FeedFormat; type?: IndicatorType;
  sha256: string; scope?: 'full' | 'delta'; confidence?: number; tlp?: Tlp; valid_days?: number;
}
export interface BundleManifest { format: string; created_at?: string; publisher?: string; files: BundleFileEntry[] }

const SAFE_REL = /^(?!\/)(?!.*(^|\/)\.\.?(\/|$))[A-Za-z0-9._ +/-]{1,256}$/;
const FEED_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export function validateManifest(m: any): BundleManifest {
  if (!m || m.format !== BUNDLE_FORMAT) throw new Error(`bundle manifest format must be ${BUNDLE_FORMAT}`);
  if (!Array.isArray(m.files) || m.files.length === 0 || m.files.length > 1000) throw new Error('bundle manifest lists no files (or more than 1000)');
  const seen = new Set<string>();
  for (const f of m.files) {
    if (typeof f?.path !== 'string' || !SAFE_REL.test(f.path)) throw new Error(`bundle file path ${JSON.stringify(f?.path)} is not a safe relative path`);
    if (typeof f.feed !== 'string' || !FEED_ID.test(f.feed) || f.feed === 'manual') throw new Error(`bundle file ${f.path}: feed id must match ${FEED_ID} and not be "manual"`);
    if (!FEED_FORMATS.includes(f.format)) throw new Error(`bundle file ${f.path}: format must be one of ${FEED_FORMATS.join(', ')}`);
    if (f.type !== undefined && !INDICATOR_TYPES.includes(f.type)) throw new Error(`bundle file ${f.path}: unknown indicator type`);
    if (f.format === 'plain' && !f.type) throw new Error(`bundle file ${f.path}: a plain file must declare its type`);
    if (f.format === 'builtin' && !builtinFeed(f.feed)) throw new Error(`bundle file ${f.path}: format builtin needs a built-in feed id, not ${f.feed}`);
    if (typeof f.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(f.sha256)) throw new Error(`bundle file ${f.path}: sha256 must be 64 lowercase hex`);
    if (f.scope !== undefined && f.scope !== 'full' && f.scope !== 'delta') throw new Error(`bundle file ${f.path}: scope must be full or delta`);
    if (f.valid_days !== undefined && !(Number.isInteger(f.valid_days) && f.valid_days >= 1 && f.valid_days <= 365)) throw new Error(`bundle file ${f.path}: valid_days must be 1–365`);
    if (seen.has(f.path)) throw new Error(`bundle file ${f.path} is listed twice`);
    seen.add(f.path);
  }
  return m as BundleManifest;
}

export interface VerifiedBundle { manifest: BundleManifest; keyId: string; manifestSha256: string; files: Array<BundleFileEntry & { data: Buffer }> }

/**
 * Verify a bundle: the Ed25519 signature over the exact manifest bytes by a
 * trusted key, then every file's SHA-256. Fail closed: no trusted key, a bad
 * signature or one mismatching file refuses the whole bundle.
 */
export function verifyBundle(manifestBytes: Buffer, signature: Buffer, getFile: (path: string) => Buffer, trusted: Array<{ keyId: string; raw: Buffer }>): VerifiedBundle {
  if (!trusted.length) throw new Error('no trusted bundle publisher key is configured; the bundle is refused');
  const signer = trusted.find((k) => verifyEd25519(k.raw, manifestBytes, signature));
  if (!signer) throw new Error('the bundle signature does not verify with any trusted publisher key');
  let manifest: BundleManifest;
  try { manifest = validateManifest(JSON.parse(manifestBytes.toString('utf8'))); }
  catch (err) { throw new Error(`bundle manifest: ${(err as Error).message}`); }
  const files = manifest.files.map((f) => {
    const data = getFile(f.path);
    if (data.length > MAX_FEED_BYTES) throw new Error(`bundle file ${f.path} is too large`);
    const got = sha256hex(data);
    if (got !== f.sha256) throw new Error(`bundle file ${f.path}: SHA-256 ${got} does not match the manifest`);
    return { ...f, data };
  });
  return { manifest, keyId: signer.keyId, manifestSha256: sha256hex(manifestBytes), files };
}

/** A bundle directory: manifest.json, manifest.sig (base64) and the files. */
export function readBundleDir(dir: string, trusted: Array<{ keyId: string; raw: Buffer }>): VerifiedBundle {
  const root = resolve(dir);
  const read = (rel: string) => {
    const full = resolve(root, rel);
    if (!full.startsWith(root + sep)) throw new Error(`bundle file ${rel} escapes the bundle`);
    const st = statSync(full);
    if (!st.isFile() || st.size > MAX_FEED_BYTES) throw new Error(`bundle file ${rel} is not a regular file of allowed size`);
    return readFileSync(full);
  };
  const sig = Buffer.from(read('manifest.sig').toString('utf8').trim(), 'base64');
  return verifyBundle(read('manifest.json'), sig, read, trusted);
}

export function listBundleDirs(base: string | undefined): string[] {
  if (!base) return [];
  try {
    return readdirSync(base).filter((n) => /^[A-Za-z0-9._-]{1,128}$/.test(n) && statSync(join(base, n)).isDirectory()
      && statSync(join(base, n, 'manifest.json'), { throwIfNoEntry: false })?.isFile()).sort();
  } catch { return []; }
}

// ── Online feed configuration ────────────────────────────────────────────────

export interface OnlineFeed { id: string; name: string; url: string; format: FeedFormat; type?: IndicatorType; confidence: number; tlp: Tlp; intervalHours: number; maxBytes: number; validDays: number }

/** TI_FEEDS: a JSON list. Invalid entries are refused with the reason (never half-applied). */
export function parseFeedConfig(json: string | undefined): { feeds: OnlineFeed[]; errors: string[] } {
  if (!json || !json.trim()) return { feeds: [], errors: [] };
  let list: any;
  try { list = JSON.parse(json); } catch { return { feeds: [], errors: ['TI_FEEDS is not valid JSON'] }; }
  if (!Array.isArray(list)) return { feeds: [], errors: ['TI_FEEDS must be a JSON array'] };
  const feeds: OnlineFeed[] = [];
  const errors: string[] = [];
  for (const [i, f] of list.slice(0, 50).entries()) {
    const why = (m: string) => errors.push(`TI_FEEDS[${i}]: ${m}`);
    if (typeof f?.id !== 'string' || !FEED_ID.test(f.id) || f.id === 'manual') { why('id must be a lowercase feed id'); continue; }
    let u: URL;
    try { u = new URL(f.url); } catch { why('url is not a URL'); continue; }
    if (u.protocol !== 'https:') { why('url must be https'); continue; }
    if (!FEED_FORMATS.includes(f.format)) { why(`format must be one of ${FEED_FORMATS.join(', ')}`); continue; }
    if (f.type !== undefined && !INDICATOR_TYPES.includes(f.type)) { why('unknown type'); continue; }
    if (f.format === 'plain' && !f.type) { why('a plain feed must declare its type'); continue; }
    if (f.format === 'builtin') { why('built-in feeds are configured in the console (Threat Intelligence > Feeds), not in TI_FEEDS'); continue; }
    if (feeds.some((x) => x.id === f.id)) { why('duplicate id'); continue; }
    const hours = Number(f.interval_hours ?? 24);
    const mb = Number(f.max_mb ?? 16);
    feeds.push({
      id: f.id, name: typeof f.name === 'string' ? f.name.slice(0, 100) : f.id, url: u.toString(), format: f.format, type: f.type,
      confidence: clampConf(f.confidence) ?? 60, tlp: asTlp(f.tlp) ?? 'clear',
      intervalHours: Number.isFinite(hours) && hours >= 1 && hours <= 720 ? hours : 24,
      maxBytes: Math.round((Number.isFinite(mb) && mb > 0 && mb <= 64 ? mb : 16) * 1024 * 1024),
      validDays: Number.isInteger(f.valid_days) && f.valid_days >= 1 && f.valid_days <= 365 ? f.valid_days : 90,
    });
  }
  return { feeds, errors };
}

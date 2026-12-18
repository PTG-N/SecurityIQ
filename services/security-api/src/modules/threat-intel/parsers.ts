import { csvSplit, MAX_FEED_BYTES, ParsedFeed, ParsedIndicator } from '../soc/threat-intel/feeds';
import { inferType, IndicatorType, normalise, urlHost } from '../soc/threat-intel/indicators';
import { builtinFeed, BuiltinFeed } from './catalogue';

/**
 * Parsers of the built-in feeds (catalogue.ts), each for the publisher's
 * documented file format. Strict and bounded: a row that does not validate
 * is counted as rejected with a reason, never guessed. Rows past the
 * feed's maxRows are counted as capped by the importer.
 */

const MAX_REASONS = 20;
const empty = (): ParsedFeed => ({ indicators: [], campaigns: [], actors: [], rejected: 0, rejectReasons: [] });
function reject(out: ParsedFeed, why: string) {
  out.rejected += 1;
  if (out.rejectReasons.length < MAX_REASONS) out.rejectReasons.push(why.slice(0, 200));
}
const TAG = /^[a-z0-9][a-z0-9:._ -]{0,39}$/;
const tag = (s: unknown) => (typeof s === 'string' && TAG.test(s.trim().toLowerCase()) ? [s.trim().toLowerCase()] : []);
const lines = (text: string, max: number) => text.split(/\r?\n/, max + 1000);

function push(out: ParsedFeed, type: IndicatorType, raw: string, extra: Partial<ParsedIndicator> = {}) {
  try { out.indicators.push({ type, value: normalise(type, raw), ...extra }); }
  catch (err) { reject(out, `${(err as Error).message}: ${raw.slice(0, 80)}`); }
}
const ipType = (v: string): IndicatorType => (v.includes(':') ? 'ipv6' : 'ipv4');

/** Feodo Tracker ipblocklist*.json: an array of {ip_address, port, status, first_seen, last_online, malware, ...}. */
function feodo(text: string, f: BuiltinFeed): ParsedFeed {
  const out = empty();
  let doc: unknown;
  try { doc = JSON.parse(text); } catch { throw new Error('Feodo Tracker file is not JSON'); }
  if (!Array.isArray(doc)) throw new Error('Feodo Tracker file is not a JSON array');
  for (const r of doc.slice(0, f.maxRows + 1000) as any[]) {
    if (typeof r?.ip_address !== 'string') { reject(out, 'row without ip_address'); continue; }
    const malware = typeof r.malware === 'string' ? r.malware.slice(0, 60) : undefined;
    push(out, ipType(r.ip_address), r.ip_address, {
      description: `Botnet C2${malware ? ` (${malware})` : ''}${r.port ? ` port ${Number(r.port)}` : ''}${r.status ? `, ${String(r.status).slice(0, 20)}` : ''}`,
      tags: ['botnet_cc', ...tag(malware)],
    });
  }
  return out;
}

/** SSL Blacklist sslipblacklist.csv: '#' comments, rows "Firstseen,DstIP,DstPort". */
function sslbl(text: string, f: BuiltinFeed): ParsedFeed {
  const out = empty();
  for (const l of lines(text, f.maxRows)) {
    const t = l.trim();
    if (!t || t.startsWith('#')) continue;
    const c = csvSplit(t);
    if (c.length < 2) { reject(out, `short row: ${t.slice(0, 80)}`); continue; }
    push(out, ipType(c[1]), c[1], { description: `Botnet C2 (SSL Blacklist)${c[2] ? ` port ${c[2].slice(0, 5)}` : ''}`, tags: ['botnet_cc'] });
  }
  return out;
}

/** Spamhaus drop_v4.json / drop_v6.json: one JSON object per line; the metadata line has type "metadata". */
function spamhausDrop(text: string, f: BuiltinFeed): ParsedFeed {
  const out = empty();
  let meta = false;
  for (const l of lines(text, f.maxRows)) {
    const t = l.trim();
    if (!t) continue;
    let o: any;
    try { o = JSON.parse(t); } catch { reject(out, `line is not JSON: ${t.slice(0, 80)}`); continue; }
    if (o?.type === 'metadata') { meta = true; continue; }
    if (typeof o?.cidr !== 'string') { reject(out, 'record without cidr'); continue; }
    const sbl = typeof o.sblid === 'string' && /^SBL\d{1,10}$/.test(o.sblid) ? o.sblid : undefined;
    push(out, 'cidr', o.cidr, { description: `Spamhaus DROP${sbl ? ` ${sbl}` : ''}: hijacked or criminal netblock (data © The Spamhaus Project)`,
      tags: ['drop'], externalId: sbl });
  }
  if (!meta) throw new Error('Spamhaus DROP file has no metadata line (truncated or not a DROP file)');
  return out;
}

/** One value per line; '#' starts a comment line. The feed declares the type. */
function plainLines(text: string, f: BuiltinFeed): ParsedFeed {
  const out = empty();
  const type = f.type!;
  for (const l of lines(text, f.maxRows)) {
    const t = l.trim();
    if (!t || t.startsWith('#')) continue;
    push(out, type, type === 'url' ? t : t.split(/\s+/)[0]);
  }
  return out;
}

/** URLhaus csv_recent: '#' comments; "id","dateadded","url","url_status","last_online","threat","tags","urlhaus_link","reporter". */
function urlhaus(text: string, f: BuiltinFeed): ParsedFeed {
  const out = empty();
  for (const l of lines(text, f.maxRows)) {
    const t = l.trim();
    if (!t || t.startsWith('#')) continue;
    const c = csvSplit(t);
    if (c.length < 7) { reject(out, `short row: ${t.slice(0, 80)}`); continue; }
    const [id, , url, status, , threat, tags] = c;
    if (status && status !== 'online') continue; // offline URLs are history, not indicators
    const tg = ['malware_download', ...tags.split(',').flatMap(tag)].slice(0, 20);
    push(out, 'url', url, { description: `URLhaus ${id}: ${threat.slice(0, 60)}`, tags: tg, externalId: `urlhaus:${id}` });
    const h = urlHost(url);
    if (h) { const k = inferType(h); if (k === 'domain' || k === 'ipv4') push(out, k, h, { description: `Host of URLhaus ${id}`, tags: tg, confidence: Math.max(0, f.confidence - 10) }); }
  }
  return out;
}

/** ThreatFox export/csv/recent: '#' comments; quoted columns first_seen_utc, ioc_id, ioc_value, ioc_type, threat_type, fk_malware, malware_alias, malware_printable, last_seen_utc, confidence_level, ... */
function threatfox(text: string, f: BuiltinFeed): ParsedFeed {
  const out = empty();
  const types: Record<string, IndicatorType> = { sha256_hash: 'sha256', sha1_hash: 'sha1', md5_hash: 'md5', domain: 'domain', url: 'url', 'ip:port': 'ipv4' };
  for (const l of lines(text, f.maxRows)) {
    const t = l.trim();
    if (!t || t.startsWith('#')) continue;
    const c = csvSplit(t.replace(/", "/g, '","'));
    if (c.length < 10) { reject(out, `short row: ${t.slice(0, 80)}`); continue; }
    const [, id, value, kind, threat, , , malware, , conf] = c;
    const type = types[kind];
    if (!type) { reject(out, `ioc_type ${kind.slice(0, 20)} not supported`); continue; }
    const v = kind === 'ip:port' ? value.replace(/:\d+$/, '') : value;
    const n = Number(conf);
    push(out, type === 'ipv4' ? ipType(v) : type, v, { description: `ThreatFox ${id}: ${threat.slice(0, 40)} ${malware.slice(0, 60)}`.trim(),
      confidence: Number.isInteger(n) && n >= 0 && n <= 100 ? n : undefined, tags: [...tag(threat), ...tag(malware)], externalId: `threatfox:${id}`,
    });
  }
  return out;
}

const PARSERS = { 'feodo-json': feodo, 'sslbl-ip-csv': sslbl, 'spamhaus-drop': spamhausDrop, lines: plainLines, 'urlhaus-csv': urlhaus, 'threatfox-csv': threatfox };

/** Parse a built-in feed's file. Throws when the file as a whole is not the feed's format. */
export function parseBuiltin(feedId: string, data: Buffer): ParsedFeed {
  const f = builtinFeed(feedId);
  if (!f) throw new Error(`${feedId} is not a built-in feed`);
  if (data.length > Math.min(f.maxBytes, MAX_FEED_BYTES)) throw new Error(`${feedId}: file larger than ${f.maxBytes} bytes`);
  return PARSERS[f.parser](data.toString('utf8'), f);
}

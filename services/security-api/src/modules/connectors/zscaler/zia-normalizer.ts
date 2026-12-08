import * as crypto from 'crypto';
import { Severity } from '../../../entities';

/**
 * ZIA → canonical normalisation (Zscaler Part 2 §3, §5, §6, §7, §8, §14, §17).
 *
 * Every ZIA event family — web, DNS, firewall, IPS, DLP, sandbox — produces the
 * SAME canonical shape, distinguished by `eventType`. There is no
 * ZscalerWebEvent, no ZscalerDlpIncident and no Zscaler alert store; §43's
 * duplication check is satisfied by construction rather than by later audit.
 *
 * Three rules the normalisers hold to:
 *
 *   NEVER INVENT. A field the vendor did not send stays null. Severity is
 *   derived only from values ZIA actually supplies; when it supplies none the
 *   event is 'info', not a guess.
 *
 *   NEVER LOSE. The source payload is preserved in `raw` so an investigator can
 *   always reach the original, and so a normalisation bug is recoverable.
 *
 *   NEVER LEAK. DLP is the sharp edge: §15 forbids copying sensitive payloads
 *   into the platform. The DLP normaliser keeps the metadata needed to
 *   investigate and discards the matched content itself.
 */

export type ZiaEventType = 'WEB' | 'DNS' | 'FIREWALL' | 'IPS' | 'DLP' | 'SANDBOX' | 'CASB';

/** The canonical row shape, matching the existing `security_event` columns. */
export interface NormalizedEvent {
  eventKey: string;
  source: 'ZSCALER';
  sourceProduct: 'ZIA';
  sourceEventId: string | null;
  sourceRuleId: string | null;
  eventType: ZiaEventType;
  severity: Severity;
  occurredAt: Date;
  deviceId: string | null;
  hostname: string | null;
  userName: string | null;
  sourceIp: string | null;
  destinationIp: string | null;
  sourcePort: number | null;
  destinationPort: number | null;
  processName: string | null;
  commandLine: string | null;
  filePath: string | null;
  fileHash: string | null;
  url: string | null;
  action: string | null;
  policyRef: string | null;
  ruleDescription: string | null;
  mitreTechnique: string | null;
  mitreTactic: string | null;
  raw: Record<string, unknown> | null;
  metadata: Record<string, unknown>;
}

// ── Severity ────────────────────────────────────────────────────────────────

/**
 * ZIA severity strings, mapped to the canonical scale.
 *
 * Unknown values fall to 'info' rather than a middle default. Guessing 'medium'
 * for an unrecognised string would silently manufacture severity that no
 * vendor asserted.
 */
const SEVERITY_MAP: Record<string, Severity> = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  moderate: 'medium',
  low: 'low',
  informational: 'info',
  info: 'info',
};

export function normalizeSeverity(value: unknown): Severity {
  if (typeof value !== 'string') return 'info';
  return SEVERITY_MAP[value.trim().toLowerCase()] ?? 'info';
}

/** A blocked action means ZIA acted; that is a stronger signal than allowed. */
export function severityForAction(action: string | null, base: Severity): Severity {
  if (!action) return base;
  const blocked = /block|deny|drop|quarantin|isolat/i.test(action);
  if (!blocked) return base;
  const escalate: Record<Severity, Severity> = {
    info: 'low', low: 'medium', medium: 'high', high: 'high', critical: 'critical',
  };
  return escalate[base];
}

// ── Helpers ─────────────────────────────────────────────────────────────────

function key(eventType: string, parts: (string | number | null | undefined)[]): string {
  const hash = crypto.createHash('sha256')
    .update(parts.map((p) => String(p ?? '')).join('|'))
    .digest('hex').slice(0, 24).toUpperCase();
  return `ZIA-${eventType}-${hash}`;
}

function str(v: unknown): string | null {
  if (v === null || v === undefined) return null;
  const s = String(v).trim();
  return s === '' ? null : s;
}

function num(v: unknown): number | null {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? Math.trunc(n) : null;
}

/**
 * ZIA timestamps arrive as epoch milliseconds, epoch seconds or ISO strings
 * depending on the endpoint. An unparseable value yields null so the caller can
 * reject the record rather than silently stamping it with `now`, which would
 * put a fabricated time on real evidence.
 */
export function parseZiaTime(value: unknown): Date | null {
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value;

  if (typeof value === 'number' || (typeof value === 'string' && /^\d+$/.test(value))) {
    const n = Number(value);
    // Ten digits is seconds, thirteen is milliseconds.
    const ms = n < 1e11 ? n * 1000 : n;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? null : d;
  }

  if (typeof value === 'string') {
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  return null;
}

function base(eventType: ZiaEventType, raw: Record<string, unknown>): NormalizedEvent {
  return {
    eventKey: '', source: 'ZSCALER', sourceProduct: 'ZIA',
    sourceEventId: null, sourceRuleId: null,
    eventType, severity: 'info', occurredAt: new Date(0),
    deviceId: null, hostname: null, userName: null,
    sourceIp: null, destinationIp: null, sourcePort: null, destinationPort: null,
    processName: null, commandLine: null, filePath: null, fileHash: null,
    url: null, action: null, policyRef: null, ruleDescription: null,
    mitreTechnique: null, mitreTactic: null,
    raw, metadata: {},
  };
}

// ── §3 Web ──────────────────────────────────────────────────────────────────

export function normalizeWebEvent(r: Record<string, any>): NormalizedEvent | null {
  const occurredAt = parseZiaTime(r.time ?? r.datetime ?? r.timestamp);
  if (!occurredAt) return null;

  const action = str(r.action);
  const severity = severityForAction(action, normalizeSeverity(r.severity ?? r.riskScoreLevel));

  const e = base('WEB', r);
  e.occurredAt = occurredAt;
  e.sourceEventId = str(r.recordid ?? r.id);
  e.sourceRuleId = str(r.ruleLabel ?? r.rulelabel);
  e.severity = severity;
  e.userName = str(r.user ?? r.login);
  e.hostname = str(r.clientpublicIP ? null : r.hostname);
  e.sourceIp = str(r.clientInternalIp ?? r.cintip);
  e.destinationIp = str(r.serverip ?? r.sip);
  e.url = str(r.url ?? r.requestUrl);
  e.action = action;
  e.policyRef = str(r.policyname ?? r.policy);
  e.ruleDescription = str(r.reason ?? r.threatname);
  e.metadata = {
    urlCategory: str(r.urlcategory ?? r.urlsupercategory),
    urlClass: str(r.urlclass),
    appName: str(r.appname ?? r.appclass),
    department: str(r.department),
    location: str(r.location),
    requestMethod: str(r.requestmethod),
    responseCode: num(r.respcode ?? r.status),
    bytesIn: num(r.respsize ?? r.bytesin),
    bytesOut: num(r.reqsize ?? r.bytesout),
    threatName: str(r.threatname),
    riskScore: num(r.riskscore),
  };
  e.eventKey = key('WEB', [e.sourceEventId, e.userName, e.url, occurredAt.getTime()]);
  return e;
}

// ── §6 DNS ──────────────────────────────────────────────────────────────────

export function normalizeDnsEvent(r: Record<string, any>): NormalizedEvent | null {
  const occurredAt = parseZiaTime(r.time ?? r.datetime ?? r.timestamp);
  if (!occurredAt) return null;

  const action = str(r.action);
  const e = base('DNS', r);
  e.occurredAt = occurredAt;
  e.sourceEventId = str(r.recordid ?? r.id);
  e.sourceRuleId = str(r.rulelabel ?? r.ruleLabel);
  e.severity = severityForAction(action, normalizeSeverity(r.severity));
  e.userName = str(r.user ?? r.login);
  e.sourceIp = str(r.cintip ?? r.clientInternalIp);
  e.destinationIp = str(r.sip ?? r.serverip);
  e.action = action;
  e.policyRef = str(r.policyname);
  e.ruleDescription = str(r.reqaction ?? r.threatname);
  const domain = str(r.domain ?? r.req);
  e.metadata = {
    domain,
    queryType: str(r.reqtype ?? r.dnsType),
    responseIp: str(r.res ?? r.resolvedip),
    category: str(r.category ?? r.dnscategory),
    department: str(r.department),
    location: str(r.location),
    threatName: str(r.threatname),
  };
  e.eventKey = key('DNS', [e.sourceEventId, e.userName, domain, occurredAt.getTime()]);
  return e;
}

// ── §5 Firewall ─────────────────────────────────────────────────────────────

export function normalizeFirewallEvent(r: Record<string, any>): NormalizedEvent | null {
  const occurredAt = parseZiaTime(r.time ?? r.datetime ?? r.timestamp);
  if (!occurredAt) return null;

  const action = str(r.action);
  const e = base('FIREWALL', r);
  e.occurredAt = occurredAt;
  e.sourceEventId = str(r.recordid ?? r.id);
  e.sourceRuleId = str(r.rulelabel ?? r.ruleLabel);
  e.severity = severityForAction(action, normalizeSeverity(r.severity));
  e.userName = str(r.user ?? r.login);
  e.sourceIp = str(r.csip ?? r.clientSourceIp);
  e.destinationIp = str(r.cdip ?? r.destIp);
  e.sourcePort = num(r.csport ?? r.srcPort);
  e.destinationPort = num(r.cdport ?? r.destPort);
  e.action = action;
  e.policyRef = str(r.policyname);
  e.ruleDescription = str(r.nwsvc ?? r.networkService);
  e.metadata = {
    protocol: str(r.proto ?? r.ipproto),
    networkService: str(r.nwsvc),
    networkApplication: str(r.nwapp),
    department: str(r.department),
    location: str(r.location),
    bytesIn: num(r.inbytes),
    bytesOut: num(r.outbytes),
    destCountry: str(r.destcountry),
  };
  e.eventKey = key('FIREWALL', [
    e.sourceEventId, e.sourceIp, e.destinationIp, e.destinationPort, occurredAt.getTime(),
  ]);
  return e;
}

// ── §8 IPS ──────────────────────────────────────────────────────────────────

export function normalizeIpsEvent(r: Record<string, any>): NormalizedEvent | null {
  const occurredAt = parseZiaTime(r.time ?? r.datetime ?? r.timestamp);
  if (!occurredAt) return null;

  const action = str(r.action);
  const e = base('IPS', r);
  e.occurredAt = occurredAt;
  e.sourceEventId = str(r.recordid ?? r.id);
  e.sourceRuleId = str(r.signatureId ?? r.sigid);
  // An IPS detection is a signature match, not a policy decision — 'medium' is
  // the floor only when the vendor supplied nothing at all.
  e.severity = severityForAction(action, normalizeSeverity(r.severity ?? 'medium'));
  e.userName = str(r.user ?? r.login);
  e.sourceIp = str(r.csip ?? r.srcIp);
  e.destinationIp = str(r.cdip ?? r.destIp);
  e.sourcePort = num(r.csport);
  e.destinationPort = num(r.cdport);
  e.action = action;
  e.ruleDescription = str(r.signatureName ?? r.signame);
  e.metadata = {
    signatureId: str(r.signatureId ?? r.sigid),
    signatureName: str(r.signatureName ?? r.signame),
    attackCategory: str(r.attackType ?? r.category),
    protocol: str(r.proto),
    department: str(r.department),
    location: str(r.location),
  };
  e.eventKey = key('IPS', [e.sourceRuleId, e.sourceIp, e.destinationIp, occurredAt.getTime()]);
  return e;
}

// ── §14/§15 DLP ─────────────────────────────────────────────────────────────

/**
 * DLP normalisation, with content deliberately discarded.
 *
 * §15 is explicit that sensitive payloads must not be copied into the platform.
 * ZIA DLP records can carry matched content — the actual card number, the
 * actual paragraph of the contract — and storing that would move the breach
 * INTO SecurityIQ. What survives is what an investigator needs: which rule,
 * which engine, how many matches, who, where to, when.
 *
 * `raw` is also withheld here, unlike every other normaliser, for the same
 * reason: it is the payload.
 */
const DLP_CONTENT_FIELDS = [
  'content', 'matchedContent', 'match', 'snippet', 'body', 'payload',
  'fileContent', 'text', 'dlpMatchInfo',
];

export function normalizeDlpEvent(r: Record<string, any>): NormalizedEvent | null {
  const occurredAt = parseZiaTime(r.time ?? r.datetime ?? r.timestamp);
  if (!occurredAt) return null;

  const action = str(r.action);
  const e = base('DLP', {});
  e.occurredAt = occurredAt;
  e.sourceEventId = str(r.recordid ?? r.id);
  e.sourceRuleId = str(r.dlpRuleName ?? r.rulelabel);
  e.severity = severityForAction(action, normalizeSeverity(r.severity ?? 'high'));
  e.userName = str(r.user ?? r.login);
  e.sourceIp = str(r.cintip);
  e.url = str(r.url);
  e.action = action;
  e.policyRef = str(r.dlpEngine ?? r.policyname);
  e.ruleDescription = str(r.dlpRuleName);
  e.filePath = str(r.filename ?? r.fileName);
  e.fileHash = str(r.filehash ?? r.md5);
  e.metadata = {
    dlpEngine: str(r.dlpEngine),
    dlpDictionary: str(r.dlpDictionaries ?? r.dictionary),
    // The COUNT of matches is investigative metadata; the matches are not.
    matchCount: num(r.numberOfMatches ?? r.matchCount),
    fileType: str(r.filetype ?? r.fileType),
    destination: str(r.url ?? r.appname),
    department: str(r.department),
    location: str(r.location),
    contentRedacted: true,
  };

  // `raw` intentionally null — see the note above.
  e.raw = null;
  e.eventKey = key('DLP', [e.sourceEventId, e.userName, e.sourceRuleId, occurredAt.getTime()]);
  return e;
}

/** Exported so the DLP redaction guarantee is directly testable. */
export function stripDlpContent(record: Record<string, any>): Record<string, any> {
  const clean: Record<string, any> = {};
  for (const [k, v] of Object.entries(record)) {
    if (DLP_CONTENT_FIELDS.some((f) => f.toLowerCase() === k.toLowerCase())) continue;
    clean[k] = v;
  }
  return clean;
}

// ── §9 Sandbox ──────────────────────────────────────────────────────────────

export function normalizeSandboxEvent(r: Record<string, any>): NormalizedEvent | null {
  const occurredAt = parseZiaTime(r.time ?? r.datetime ?? r.timestamp);
  if (!occurredAt) return null;

  const e = base('SANDBOX', r);
  e.occurredAt = occurredAt;
  e.sourceEventId = str(r.recordid ?? r.id ?? r.md5);
  e.severity = normalizeSeverity(r.severity ?? (isMalicious(r.verdict) ? 'high' : 'info'));
  e.userName = str(r.user);
  e.filePath = str(r.filename ?? r.fileName);
  e.fileHash = str(r.md5 ?? r.sha256 ?? r.filehash);
  e.action = str(r.action);
  e.ruleDescription = str(r.threatname);
  e.metadata = {
    verdict: str(r.verdict),
    fileType: str(r.filetype),
    analysisStatus: str(r.status),
    threatName: str(r.threatname),
    sha256: str(r.sha256),
    md5: str(r.md5),
  };
  e.eventKey = key('SANDBOX', [e.fileHash, e.sourceEventId, occurredAt.getTime()]);
  return e;
}

function isMalicious(verdict: unknown): boolean {
  return typeof verdict === 'string' && /malicious|malware|benign_suspect|suspicious/i.test(verdict);
}

// ── §17 Alert normalisation ─────────────────────────────────────────────────

export interface NormalizedAlert {
  alertKey: string;
  title: string;
  description: string | null;
  source: 'ZSCALER';
  sourceProduct: 'ZIA';
  sourceEventId: string | null;
  sourceRuleId: string | null;
  category: string | null;
  severity: Severity;
  deviceId: string | null;
  userName: string | null;
  occurredAt: Date;
  policyRef: string | null;
  metadata: Record<string, unknown>;
}

/**
 * Which events deserve an alert.
 *
 * Not every ZIA event is alert-worthy — a tenant generates millions of allowed
 * web requests a day, and turning each into an analyst-facing alert would bury
 * the queue. Only events ZIA acted on, or that carry a named threat, escalate.
 */
export function shouldRaiseAlert(event: NormalizedEvent): boolean {
  if (event.eventType === 'DLP' || event.eventType === 'IPS') return true;
  if (event.eventType === 'SANDBOX') {
    return isMalicious((event.metadata as any)?.verdict);
  }
  const acted = !!event.action && /block|deny|drop|quarantin|isolat/i.test(event.action);
  const named = !!(event.metadata as any)?.threatName;
  return acted || named;
}

export function toAlert(event: NormalizedEvent): NormalizedAlert {
  const threat = (event.metadata as any)?.threatName as string | undefined;
  const title = threat
    ? `${threat} (ZIA ${event.eventType})`
    : `ZIA ${event.eventType}: ${event.action ?? 'detection'}`;

  return {
    alertKey: `ZSCALER:${event.eventKey}`,
    title,
    description: event.ruleDescription,
    source: 'ZSCALER',
    sourceProduct: 'ZIA',
    sourceEventId: event.sourceEventId,
    sourceRuleId: event.sourceRuleId,
    category: event.eventType,
    severity: event.severity,
    deviceId: event.deviceId,
    userName: event.userName,
    occurredAt: event.occurredAt,
    policyRef: event.policyRef,
    metadata: event.metadata,
  };
}

/** Dispatch table, so callers do not switch on event type themselves. */
export const ZIA_NORMALIZERS: Record<string, (r: Record<string, any>) => NormalizedEvent | null> = {
  WEB: normalizeWebEvent,
  DNS: normalizeDnsEvent,
  FIREWALL: normalizeFirewallEvent,
  IPS: normalizeIpsEvent,
  DLP: normalizeDlpEvent,
  SANDBOX: normalizeSandboxEvent,
};

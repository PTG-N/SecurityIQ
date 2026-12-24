/**
 * App Control (decision 17, SME EPP-01; docs/agent/APP-CONTROL.md): the typed
 * policy model and its compiler into Windows App Control (WDAC) policy XML.
 *
 * Admins edit typed rules only; no XML is accepted from the API. The
 * compiler writes the exact canonical XML the agent's writer produces
 * (agent/securityiq-agent/internal/modules/appcontrol/sipolicy.go Marshal):
 * the agent re-parses it strictly and re-writes it before Windows converts
 * it, and the golden files under the agent's testdata keep both in step.
 *
 * Dependency-free (plain TS) apart from node:crypto.
 */
import { createHash } from 'node:crypto';

export class AppControlInputError extends Error {}

function fail(msg: string): never {
  throw new AppControlInputError(msg);
}

// ── Fixed IDs and templates (mirror sipolicy.go) ─────────────────────────

export const BASE_POLICY_ID = '{B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A11}';
export const SUPPLEMENTAL_POLICY_ID = '{B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A12}';
export const WINDOWS_PLATFORM_ID = '{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}';
const NS = 'urn:schemas-microsoft-com:sipolicy';
export const AGENT_INSTALL_PATH = '%OSDRIVE%\\Program Files\\SecurityIQ\\*';
export const AGENT_STATE_PATH = '%OSDRIVE%\\ProgramData\\SecurityIQ\\*';
const KERNEL_ALLOW_ALL = 'ID_ALLOW_SIQ_KERNEL_ALL';

export const OPT = {
  UMCI: 'Enabled:UMCI',
  AUDIT: 'Enabled:Audit Mode',
  UNSIGNED: 'Enabled:Unsigned System Integrity Policy',
  ADVANCED_BOOT: 'Enabled:Advanced Boot Options Menu',
  BOOT_AUDIT: 'Enabled:Boot Audit On Failure',
  NO_REBOOT: 'Enabled:Update Policy No Reboot',
  SUPPLEMENTALS: 'Enabled:Allow Supplemental Policies',
  NO_SCRIPT: 'Disabled:Script Enforcement',
} as const;

const BASE_OPTIONS = [OPT.UMCI, OPT.UNSIGNED, OPT.ADVANCED_BOOT, OPT.BOOT_AUDIT, OPT.NO_REBOOT, OPT.SUPPLEMENTALS, OPT.NO_SCRIPT];

/** The Microsoft well-known roots the base template allows. */
export const MICROSOFT_ROOTS: Array<{ value: string; name: string }> = [
  { value: '04', name: 'Microsoft Product Root 1997' },
  { value: '05', name: 'Microsoft Product Root 2001' },
  { value: '06', name: 'Microsoft Product Root 2010' },
  { value: '07', name: 'Microsoft Standard Root 2011' },
  { value: '08', name: 'Microsoft Code Verification Root 2006' },
];

// ── Typed policy ─────────────────────────────────────────────────────────

export type Mode = 'audit' | 'enforce';

export interface PublisherRule {
  id: string;
  issuer_cn: string;
  issuer_tbs_sha256: string;
  publisher_cn: string;
  product_name?: string;
  file_name?: string;
  min_version?: string;
}
/** sha1: the optional Authenticode SHA-1 (CodeIntegrity "SHA1 Hash"); compiled as a second rule, as Windows' own hash rules carry both. */
export interface HashRule { id: string; sha256: string; sha1?: string; file_name?: string; note?: string }
export interface PathRule { id: string; path: string }

export interface AppControlDocument {
  mode: Mode;
  allow: { publishers: PublisherRule[]; hashes: HashRule[]; paths: PathRule[] };
  deny: { publishers: PublisherRule[]; hashes: HashRule[] };
}

export const RULE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
export const POLICY_KEY_RE = RULE_ID_RE;
const SHA256_RE = /^[0-9a-f]{64}$/;
const SHA1_RE = /^[0-9a-f]{40}$/;
const VERSION_RE = /^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$/;
const FILE_NAME_RE = /^[A-Za-z0-9 ._()+,&'-]{1,128}$/;
const PATH_CHAR_RE = /^[A-Za-z0-9 %\\._()+,&'-]+(\\\*)?$/;
const SETTING_RE = /^[A-Za-z0-9 ._()-]{1,128}$/;
// Sized so the compiled section fits the 256 KiB signed policy document
// (agent-policy.service.ts MAX_POLICY_BYTES) with room for other sections.
export const LIMITS = { allowPublishers: 128, allowHashes: 500, allowPaths: 64, denyPublishers: 64, denyHashes: 500, text: 256 };
export const ALLOWED_PATH_PREFIXES = ['%OSDRIVE%\\Program Files\\', '%OSDRIVE%\\Program Files (x86)\\', '%WINDIR%\\'];
const FORBIDDEN_PATH_PARTS = ['\\users\\', '\\programdata\\', '\\temp\\', '\\tmp\\', '\\downloads\\', '\\appdata\\', '\\windows\\temp\\',
  '\\tasks\\', '\\tracing\\', '\\debug\\'];
const AGENT_FILE_NAMES = ['securityiq-agent.exe', 'securityiq-agent-windows-amd64.exe', 'securityiq-agent-windows-arm64.exe'];

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

function onlyKeys(o: Record<string, unknown>, allowed: string[], where: string): void {
  for (const k of Object.keys(o)) if (!allowed.includes(k)) fail(`${where}: unknown key "${k}"`);
}

/** Mirror of sipolicy.go checkText: no control, bidi or XML-special characters. */
export function checkText(v: string, max: number, where: string): string {
  if (Array.from(v).length > max) fail(`${where} is longer than ${max} characters`);
  for (const ch of v) {
    const c = ch.codePointAt(0)!;
    if (c < 0x20 || c === 0x7f || ch === '"' || ch === '<' || ch === '>' || ch === '&' || (c >= 0x80 && c < 0xa0)
      || c === 0x2028 || c === 0x2029 || (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069)) {
      fail(`${where}: character U+${c.toString(16).toUpperCase().padStart(4, '0')} is not accepted`);
    }
  }
  return v;
}

function text(v: unknown, max: number, where: string, required = false): string {
  if (v === undefined || v === null || v === '') {
    if (required) fail(`${where} is required`);
    return '';
  }
  if (typeof v !== 'string') fail(`${where} must be text`);
  const s = v.trim();
  if (required && !s) fail(`${where} is required`);
  return checkText(s, max, where);
}

function versionOk(v: string): boolean {
  return VERSION_RE.test(v) && v.split('.').every((p) => Number(p) <= 65535);
}

/** Mirror of sipolicy.go CheckRulePath for admin-entered allow paths. */
export function checkRulePath(p: string, where = 'path'): string {
  if (p.length > 260) fail(`${where}: longer than 260 characters`);
  if (!PATH_CHAR_RE.test(p)) fail(`${where} "${p}" has characters outside the accepted set (no wildcard except a final \\*)`);
  const low = p.toLowerCase();
  if (!ALLOWED_PATH_PREFIXES.some((pre) => low.startsWith(pre.toLowerCase()) && p.length > pre.length)) {
    fail(`${where} "${p}" must start with ${ALLOWED_PATH_PREFIXES.join(', ')}`);
  }
  if (FORBIDDEN_PATH_PARTS.some((bad) => (low + '\\').includes(bad))) fail(`${where} "${p}" is a user-writable location`);
  for (const part of p.split('\\')) {
    if (part === '..' || part === '.') fail(`${where} "${p}" has a relative component`);
    if (part.includes('%') && part !== '%OSDRIVE%' && part !== '%WINDIR%') fail(`${where} "${p}": only the %OSDRIVE% and %WINDIR% macros are accepted`);
  }
  if (p.includes('\\\\')) fail(`${where} "${p}" has an empty component`);
  if (low.startsWith('%osdrive%\\program files\\securityiq')) fail(`${where} "${p}": the SecurityIQ folders are in the base template already`);
  return p;
}

function parsePublisher(v: unknown, where: string, deny: boolean): PublisherRule {
  if (!isObj(v)) fail(`${where} must be an object`);
  onlyKeys(v, ['id', 'issuer_cn', 'issuer_tbs_sha256', 'publisher_cn', 'product_name', 'file_name', 'min_version'], where);
  const id = typeof v.id === 'string' && RULE_ID_RE.test(v.id) ? v.id : fail(`${where}.id must match [a-z0-9][a-z0-9._-]{0,63}`);
  const tbs = typeof v.issuer_tbs_sha256 === 'string' ? v.issuer_tbs_sha256.trim().toLowerCase() : '';
  if (!SHA256_RE.test(tbs)) fail(`${where}.issuer_tbs_sha256 must be 64 hex digits (CodeIntegrity event 3089 IssuerTBSHash)`);
  const out: PublisherRule = {
    id, issuer_tbs_sha256: tbs,
    issuer_cn: text(v.issuer_cn, LIMITS.text, `${where}.issuer_cn`),
    publisher_cn: text(v.publisher_cn, LIMITS.text, `${where}.publisher_cn`, true),
  };
  const product = text(v.product_name, LIMITS.text, `${where}.product_name`);
  if (product) out.product_name = product;
  const file = text(v.file_name, 128, `${where}.file_name`);
  if (file) {
    if (!FILE_NAME_RE.test(file)) fail(`${where}.file_name "${file}" must be a bare file name`);
    if (deny && AGENT_FILE_NAMES.includes(file.toLowerCase())) fail(`${where}: the SecurityIQ agent can never be denied`);
    out.file_name = file;
  }
  const ver = text(v.min_version, 23, `${where}.min_version`);
  if (ver) {
    if (!versionOk(ver)) fail(`${where}.min_version "${ver}" must be a.b.c.d, each 0-65535`);
    out.min_version = ver;
  }
  if (ver && !file && !product) fail(`${where}.min_version needs file_name or product_name`);
  if (deny && /microsoft/i.test(out.publisher_cn)) fail(`${where}: Microsoft publishers can never be denied`);
  return out;
}

function parseHash(v: unknown, where: string, deny: boolean): HashRule {
  if (!isObj(v)) fail(`${where} must be an object`);
  onlyKeys(v, ['id', 'sha256', 'sha1', 'file_name', 'note'], where);
  const id = typeof v.id === 'string' && RULE_ID_RE.test(v.id) ? v.id : fail(`${where}.id must match [a-z0-9][a-z0-9._-]{0,63}`);
  const sha = typeof v.sha256 === 'string' ? v.sha256.trim().toLowerCase() : '';
  if (!SHA256_RE.test(sha)) fail(`${where}.sha256 must be the 64-hex Authenticode SHA-256 (CodeIntegrity "SHA256 Hash")`);
  const out: HashRule = { id, sha256: sha };
  if (v.sha1 !== undefined && v.sha1 !== null && v.sha1 !== '') {
    const s1 = typeof v.sha1 === 'string' ? v.sha1.trim().toLowerCase() : '';
    if (!SHA1_RE.test(s1)) fail(`${where}.sha1 must be the 40-hex Authenticode SHA-1 (CodeIntegrity "SHA1 Hash")`);
    out.sha1 = s1;
  }
  const file = text(v.file_name, 128, `${where}.file_name`);
  if (file) {
    if (!FILE_NAME_RE.test(file)) fail(`${where}.file_name "${file}" must be a bare file name`);
    if (deny && AGENT_FILE_NAMES.includes(file.toLowerCase())) fail(`${where}: the SecurityIQ agent can never be denied`);
    out.file_name = file;
  }
  const note = text(v.note, 200, `${where}.note`);
  if (note) out.note = note;
  return out;
}

function list<T>(v: unknown, max: number, where: string, fn: (x: unknown, w: string) => T): T[] {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) fail(`${where} must be a list`);
  if (v.length > max) fail(`${where}: at most ${max} entries`);
  return v.map((x, i) => fn(x, `${where}[${i}]`));
}

/** Validate a typed App Control document (the editor's body). */
export function parseDocument(doc: unknown): AppControlDocument {
  if (!isObj(doc)) fail('document must be an object');
  onlyKeys(doc, ['mode', 'allow', 'deny'], 'document');
  const mode = doc.mode === undefined ? 'audit' : doc.mode;
  if (mode !== 'audit' && mode !== 'enforce') fail('mode must be audit or enforce');
  const allow = doc.allow === undefined ? {} : doc.allow;
  const deny = doc.deny === undefined ? {} : doc.deny;
  if (!isObj(allow)) fail('allow must be an object');
  if (!isObj(deny)) fail('deny must be an object');
  onlyKeys(allow, ['publishers', 'hashes', 'paths'], 'allow');
  onlyKeys(deny, ['publishers', 'hashes'], 'deny');
  const out: AppControlDocument = {
    mode,
    allow: {
      publishers: list(allow.publishers, LIMITS.allowPublishers, 'allow.publishers', (x, w) => parsePublisher(x, w, false)),
      hashes: list(allow.hashes, LIMITS.allowHashes, 'allow.hashes', (x, w) => parseHash(x, w, false)),
      paths: list(allow.paths, LIMITS.allowPaths, 'allow.paths', (x, w) => {
        if (!isObj(x)) fail(`${w} must be an object`);
        onlyKeys(x, ['id', 'path'], w);
        const id = typeof x.id === 'string' && RULE_ID_RE.test(x.id) ? x.id : fail(`${w}.id must match [a-z0-9][a-z0-9._-]{0,63}`);
        if (typeof x.path !== 'string') fail(`${w}.path must be text`);
        return { id, path: checkRulePath(x.path.trim(), `${w}.path`) };
      }),
    },
    deny: {
      publishers: list(deny.publishers, LIMITS.denyPublishers, 'deny.publishers', (x, w) => parsePublisher(x, w, true)),
      hashes: list(deny.hashes, LIMITS.denyHashes, 'deny.hashes', (x, w) => parseHash(x, w, true)),
    },
  };
  const ids = new Map<string, string>();
  const all = [...out.allow.publishers, ...out.allow.hashes, ...out.allow.paths, ...out.deny.publishers, ...out.deny.hashes];
  for (const r of all) {
    const x = xmlId(r.id);
    if (ids.has(x)) fail(`rule id "${r.id}" is not unique (it collides with "${ids.get(x)}")`);
    ids.set(x, r.id);
  }
  const allowHashes = new Set(out.allow.hashes.map((h) => h.sha256));
  for (const h of out.deny.hashes) if (allowHashes.has(h.sha256)) fail(`hash ${h.sha256} is both allowed and denied`);
  return out;
}

export function xmlId(ruleId: string): string {
  return ruleId.toUpperCase().replace(/[.-]/g, '_');
}

// ── Compiler ─────────────────────────────────────────────────────────────

interface FileRule { kind: 'Allow' | 'Deny' | 'FileAttrib'; id: string; friendly: string; fileName?: string; filePath?: string;
  hash?: string; minVersion?: string; productName?: string }
interface Signer { id: string; name: string; rootType: 'TBS' | 'Wellknown'; rootValue: string; publisher?: string; fileAttrib: string[] }
interface Scenario { value: number; id: string; friendly: string; allowed: string[]; denied: string[]; fileRules: string[] }
interface SiPolicy { type: 'Base Policy' | 'Supplemental Policy'; version: string; policyId: string; basePolicyId: string; options: string[];
  fileRules: FileRule[]; signers: Signer[]; scenarios: Scenario[]; ciSigners: string[]; settings: Array<[string, string]> }

/** Mirror of Go encoding/xml EscapeText for the characters checkText lets through. */
function esc(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&#34;').replace(/'/g, '&#39;');
}

/** Mirror of sipolicy.go Marshal. */
export function marshal(p: SiPolicy): string {
  const out: string[] = [];
  const w = (indent: number, s: string) => out.push('  '.repeat(indent) + s);
  const attr = (n: string, v?: string) => (v ? ` ${n}="${esc(v)}"` : '');
  w(0, '<?xml version="1.0" encoding="utf-8"?>');
  w(0, `<SiPolicy xmlns="${NS}" PolicyType="${esc(p.type)}">`);
  w(1, `<VersionEx>${p.version}</VersionEx>`);
  w(1, `<PlatformID>${WINDOWS_PLATFORM_ID}</PlatformID>`);
  if (!p.options.length) w(1, '<Rules />');
  else {
    w(1, '<Rules>');
    for (const o of p.options) { w(2, '<Rule>'); w(3, `<Option>${esc(o)}</Option>`); w(2, '</Rule>'); }
    w(1, '</Rules>');
  }
  w(1, '<EKUs />');
  if (!p.fileRules.length) w(1, '<FileRules />');
  else {
    w(1, '<FileRules>');
    for (const r of p.fileRules) {
      w(2, `<${r.kind}${attr('ID', r.id)}${attr('FriendlyName', r.friendly)}${attr('FileName', r.fileName)}${attr('FilePath', r.filePath)}`
        + `${attr('Hash', r.hash)}${attr('MinimumFileVersion', r.minVersion)}${attr('ProductName', r.productName)} />`);
    }
    w(1, '</FileRules>');
  }
  if (!p.signers.length) w(1, '<Signers />');
  else {
    w(1, '<Signers>');
    for (const s of p.signers) {
      w(2, `<Signer ID="${esc(s.id)}" Name="${esc(s.name)}">`);
      w(3, `<CertRoot Type="${s.rootType}" Value="${esc(s.rootValue)}" />`);
      if (s.publisher) w(3, `<CertPublisher Value="${esc(s.publisher)}" />`);
      for (const r of s.fileAttrib) w(3, `<FileAttribRef RuleID="${esc(r)}" />`);
      w(2, '</Signer>');
    }
    w(1, '</Signers>');
  }
  w(1, '<SigningScenarios>');
  for (const sc of p.scenarios) {
    w(2, `<SigningScenario Value="${sc.value}" ID="${esc(sc.id)}" FriendlyName="${esc(sc.friendly)}">`);
    w(3, '<ProductSigners>');
    const lst = (outer: string, inner: string, a: string, ids: string[]) => {
      if (!ids.length) return;
      w(4, `<${outer}>`);
      for (const id of ids) w(5, `<${inner} ${a}="${esc(id)}" />`);
      w(4, `</${outer}>`);
    };
    lst('AllowedSigners', 'AllowedSigner', 'SignerId', sc.allowed);
    lst('DeniedSigners', 'DeniedSigner', 'SignerId', sc.denied);
    lst('FileRulesRef', 'FileRuleRef', 'RuleID', sc.fileRules);
    w(3, '</ProductSigners>');
    w(2, '</SigningScenario>');
  }
  w(1, '</SigningScenarios>');
  w(1, '<UpdatePolicySigners />');
  if (!p.ciSigners.length) w(1, '<CiSigners />');
  else {
    w(1, '<CiSigners>');
    for (const id of p.ciSigners) w(2, `<CiSigner SignerId="${esc(id)}" />`);
    w(1, '</CiSigners>');
  }
  w(1, '<HvciOptions>0</HvciOptions>');
  w(1, `<BasePolicyID>${p.basePolicyId}</BasePolicyID>`);
  w(1, `<PolicyID>${p.policyId}</PolicyID>`);
  if (p.settings.length) {
    w(1, '<Settings>');
    for (const [name, value] of p.settings) {
      w(2, `<Setting Provider="PolicyInfo" Key="Information" ValueName="${esc(name)}">`);
      w(3, '<Value>');
      w(4, `<String>${esc(value)}</String>`);
      w(3, '</Value>');
      w(2, '</Setting>');
    }
    w(1, '</Settings>');
  }
  w(0, '</SiPolicy>');
  return out.join('\n') + '\n';
}

/** VersionEx from the tenant-wide compile sequence (monotonic). */
export function versionFromSeq(seq: number): string {
  if (!Number.isSafeInteger(seq) || seq < 1 || seq >= 65536 * 65536) fail('compile sequence out of range');
  return `10.${Math.floor(seq / 65536)}.${seq % 65536}.0`;
}

function publisherSigner(r: PublisherRule, prefix: 'A' | 'D', rules: FileRule[]): Signer {
  const x = xmlId(r.id);
  const s: Signer = { id: `ID_SIGNER_${prefix}_${x}`, name: r.issuer_cn || r.publisher_cn, rootType: 'TBS',
    rootValue: r.issuer_tbs_sha256.toUpperCase(), publisher: r.publisher_cn, fileAttrib: [] };
  if (r.file_name || r.product_name) {
    const fa: FileRule = { kind: 'FileAttrib', id: `ID_FILEATTRIB_${prefix}_${x}`, friendly: `${r.id}`, minVersion: r.min_version || '0.0.0.0' };
    if (r.file_name) fa.fileName = r.file_name;
    if (r.product_name) fa.productName = r.product_name;
    rules.push(fa);
    s.fileAttrib.push(fa.id);
  }
  return s;
}

export interface Compiled { base_xml: string; supplemental_xml: string; policy_version: string }

/** Compile a typed document for a policy key and compile sequence. */
export function compile(doc: AppControlDocument, policyKey: string, seq: number): Compiled {
  if (!POLICY_KEY_RE.test(policyKey)) fail('policy_key must match [a-z0-9][a-z0-9._-]{0,63}');
  const version = versionFromSeq(seq);
  // Base: template, deny rules, mode.
  const bRules: FileRule[] = [
    { kind: 'Allow', id: KERNEL_ALLOW_ALL, friendly: 'SecurityIQ: drivers are never restricted', fileName: '*' },
    { kind: 'Allow', id: 'ID_ALLOW_SIQ_AGENT_INSTALL', friendly: 'SecurityIQ agent', filePath: AGENT_INSTALL_PATH },
    { kind: 'Allow', id: 'ID_ALLOW_SIQ_AGENT_STATE', friendly: 'SecurityIQ agent state and staged updates', filePath: AGENT_STATE_PATH },
  ];
  const bSigners: Signer[] = MICROSOFT_ROOTS.map((r) => ({ id: `ID_SIGNER_SIQ_MS_${r.value}`, name: r.name, rootType: 'Wellknown' as const,
    rootValue: r.value, fileAttrib: [] }));
  const denyRefs: string[] = [];
  for (const h of doc.deny.hashes) {
    const id = `ID_DENY_H_${xmlId(h.id)}`;
    bRules.push({ kind: 'Deny', id, friendly: h.file_name ? `${h.id} (${h.file_name})` : h.id, hash: h.sha256.toUpperCase() });
    denyRefs.push(id);
    if (h.sha1) {
      bRules.push({ kind: 'Deny', id: `${id}_SHA1`, friendly: `${h.id} SHA-1`, hash: h.sha1.toUpperCase() });
      denyRefs.push(`${id}_SHA1`);
    }
  }
  const deniedSigners: string[] = [];
  for (const pr of doc.deny.publishers) {
    const s = publisherSigner(pr, 'D', bRules);
    bSigners.push(s);
    deniedSigners.push(s.id);
  }
  const msIds = bSigners.filter((s) => s.rootType === 'Wellknown').map((s) => s.id);
  const base: SiPolicy = {
    type: 'Base Policy', version, policyId: BASE_POLICY_ID, basePolicyId: BASE_POLICY_ID,
    options: [...BASE_OPTIONS, ...(doc.mode === 'audit' ? [OPT.AUDIT] : [])],
    fileRules: bRules, signers: bSigners,
    scenarios: [
      { value: 131, id: 'ID_SIGNINGSCENARIO_SIQ_KERNEL', friendly: 'Kernel mode (not restricted)', allowed: [], denied: [], fileRules: [KERNEL_ALLOW_ALL] },
      { value: 12, id: 'ID_SIGNINGSCENARIO_SIQ_USER', friendly: 'User mode', allowed: msIds, denied: deniedSigners,
        fileRules: ['ID_ALLOW_SIQ_AGENT_INSTALL', 'ID_ALLOW_SIQ_AGENT_STATE', ...denyRefs] },
    ],
    ciSigners: [...msIds, ...deniedSigners],
    settings: [['Name', `SecurityIQ App Control base (${policyKey})`], ['Id', `siq-${policyKey}`]],
  };
  const settingsOk = base.settings.every(([, v]) => SETTING_RE.test(v));
  if (!settingsOk) fail('policy_key gives an invalid policy name');
  const baseXml = marshal(base);
  // Supplemental: the admin's allow rules.
  const sRules: FileRule[] = [];
  const sSigners: Signer[] = [];
  const sRefs: string[] = [];
  for (const h of doc.allow.hashes) {
    const id = `ID_ALLOW_H_${xmlId(h.id)}`;
    sRules.push({ kind: 'Allow', id, friendly: h.file_name ? `${h.id} (${h.file_name})` : h.id, hash: h.sha256.toUpperCase() });
    sRefs.push(id);
    if (h.sha1) {
      sRules.push({ kind: 'Allow', id: `${id}_SHA1`, friendly: `${h.id} SHA-1`, hash: h.sha1.toUpperCase() });
      sRefs.push(`${id}_SHA1`);
    }
  }
  for (const pth of doc.allow.paths) {
    const id = `ID_ALLOW_P_${xmlId(pth.id)}`;
    sRules.push({ kind: 'Allow', id, friendly: pth.id, filePath: pth.path });
    sRefs.push(id);
  }
  for (const pr of doc.allow.publishers) sSigners.push(publisherSigner(pr, 'A', sRules));
  let suppXml = '';
  if (sRefs.length || sSigners.length) {
    const allowed = sSigners.map((s) => s.id);
    suppXml = marshal({
      type: 'Supplemental Policy', version, policyId: SUPPLEMENTAL_POLICY_ID, basePolicyId: BASE_POLICY_ID, options: [OPT.UNSIGNED],
      fileRules: sRules, signers: sSigners,
      scenarios: [{ value: 12, id: 'ID_SIGNINGSCENARIO_SIQ_USER', friendly: 'User mode', allowed, denied: [], fileRules: sRefs }],
      ciSigners: allowed,
      settings: [['Name', `SecurityIQ App Control allow rules (${policyKey})`], ['Id', `siq-${policyKey}-allow`]],
    });
  }
  return { base_xml: baseXml, supplemental_xml: suppXml, policy_version: version };
}

// ── The agent section ────────────────────────────────────────────────────

/** The compiled section's share of the 256 KiB policy document. */
export const MAX_SECTION_BYTES = 200 * 1024;
export const DEFAULT_EVENT_RATE = 120;

export function sha256Hex(textValue: string): string {
  return createHash('sha256').update(Buffer.from(textValue, 'utf8')).digest('hex');
}

/** The exact `appcontrol` section text signed into agent policy, and its hash. */
export function sectionText(doc: AppControlDocument, policyKey: string, compiled: Compiled): { text: string; sha256: string } {
  const section = {
    enabled: true, mode: doc.mode, policy_key: policyKey, policy_version: compiled.policy_version,
    base_xml: compiled.base_xml, supplemental_xml: compiled.supplemental_xml, event_rate_per_minute: DEFAULT_EVENT_RATE,
  };
  const t = JSON.stringify(section);
  if (Buffer.byteLength(t, 'utf8') > MAX_SECTION_BYTES) fail(`the compiled App Control policy is larger than ${MAX_SECTION_BYTES} bytes`);
  return { text: t, sha256: sha256Hex(t) };
}

export interface PolicyInput { policy_key: string; name: string; description: string; document: AppControlDocument }

export function parsePolicyInput(key: string, body: unknown): PolicyInput {
  if (!POLICY_KEY_RE.test(key)) fail('policy key must match [a-z0-9][a-z0-9._-]{0,63}');
  if (!isObj(body)) fail('body must be an object');
  onlyKeys(body, ['name', 'description', 'document'], 'body');
  const name = text(body.name ?? key, 200, 'name') || key;
  const description = typeof body.description === 'string' ? body.description.slice(0, 2000) : '';
  if (/[\p{Cc}]/u.test(description.replace(/\n/g, ''))) fail('description must be printable text');
  return { policy_key: key, name, description, document: parseDocument(body.document ?? {}) };
}

export function ruleCounts(doc: AppControlDocument) {
  return {
    allow_publishers: doc.allow.publishers.length, allow_hashes: doc.allow.hashes.length, allow_paths: doc.allow.paths.length,
    deny_publishers: doc.deny.publishers.length, deny_hashes: doc.deny.hashes.length,
  };
}

// ── Rollout rules ────────────────────────────────────────────────────────

/** Rollouts reaching more than this many devices need a second person (enforce always does). */
export const SINGLE_PERSON_MAX_DEVICES = 5;

export function needsApproval(action: 'apply' | 'remove', mode: Mode | null, devices: number): boolean {
  if (action === 'apply' && mode === 'enforce') return true;
  return devices > SINGLE_PERSON_MAX_DEVICES;
}

/** Per-device state from the latest app_control_status and the expected rollout. */
export function deviceAppControlState(row: { last_state?: string | null; applied_sha256?: string | null; expected_sha256?: string | null;
  expected_action?: string | null }): 'in_sync' | 'pending' | 'suspended' | 'failed' | 'refused' | 'rolled_back' | 'lost' | 'removed' | 'not_applied' {
  const s = row.last_state ?? '';
  if (s === 'failed') return 'failed';
  if (s === 'refused') return 'refused';
  if (s === 'rolled_back') return 'rolled_back';
  if (s === 'lost') return 'lost';
  if (s === 'suspended') return 'suspended';
  if (row.expected_action === 'remove') return s === 'removed' || !s ? 'in_sync' : 'pending';
  if (!row.expected_sha256) return s === 'applied' || s === 'resumed' ? 'in_sync' : (s === 'removed' ? 'removed' : 'not_applied');
  if ((s === 'applied' || s === 'resumed' || s === 'activated') && row.applied_sha256 === row.expected_sha256) return 'in_sync';
  return 'pending';
}

// ── Suggestions from audit events ────────────────────────────────────────

export interface AuditRow {
  device_id: string;
  file_path: string | null;
  raw_event: Record<string, any> | null;
}

export interface Suggestion {
  key: string;
  kind: 'publisher' | 'hash';
  rule: PublisherRule | HashRule;
  devices: number;
  events: number;
  example_paths: string[];
}

function suggestionId(prefix: string, s: string): string {
  const base = s.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^[^a-z0-9]+/, '').slice(0, 40).replace(/[-._]+$/, '');
  return `${prefix}-${base || 'x'}`.slice(0, 64);
}

/**
 * Propose allow rules from audit-mode events (would have been blocked): a
 * signed file proposes a publisher rule (issuer TBS hash + publisher CN +
 * original file name), an unsigned one a hash rule (Authenticode SHA-256).
 * Nothing is added until an admin accepts it.
 */
export function suggest(rows: AuditRow[], existing: AppControlDocument | null, max = 200): Suggestion[] {
  const allowedHashes = new Set(existing?.allow.hashes.map((h) => h.sha256) ?? []);
  const allowedPubs = new Set(existing?.allow.publishers.map((p) => `${p.issuer_tbs_sha256}|${p.publisher_cn}|${(p.file_name ?? '').toLowerCase()}`) ?? []);
  const groups = new Map<string, { s: Suggestion; devices: Set<string> }>();
  for (const r of rows) {
    const raw = isObj(r.raw_event) ? r.raw_event : {};
    const signers = Array.isArray(raw.signers) ? raw.signers.filter(isObj) : [];
    const signer = signers.find((s: any) => typeof s.issuer_tbs_sha256 === 'string' && SHA256_RE.test(s.issuer_tbs_sha256) && typeof s.publisher_cn === 'string'
      && s.publisher_cn.trim() && !/[<>"&\p{Cc}]/u.test(s.publisher_cn));
    const fileName = typeof raw.original_file_name === 'string' && FILE_NAME_RE.test(raw.original_file_name.trim()) ? raw.original_file_name.trim() : '';
    let key: string;
    let rule: PublisherRule | HashRule;
    let kind: 'publisher' | 'hash';
    if (signer) {
      const pub = String(signer.publisher_cn).trim().slice(0, LIMITS.text);
      const issuer = typeof signer.issuer_cn === 'string' && !/[<>"&\p{Cc}]/u.test(signer.issuer_cn) ? signer.issuer_cn.trim().slice(0, LIMITS.text) : '';
      key = `p|${signer.issuer_tbs_sha256}|${pub}|${fileName.toLowerCase()}`;
      if (allowedPubs.has(`${signer.issuer_tbs_sha256}|${pub}|${fileName.toLowerCase()}`)) continue;
      kind = 'publisher';
      rule = { id: suggestionId('pub', fileName || pub), issuer_cn: issuer, issuer_tbs_sha256: String(signer.issuer_tbs_sha256), publisher_cn: pub,
        ...(fileName ? { file_name: fileName } : {}) };
    } else {
      const sha = typeof raw.sha256_authenticode === 'string' && SHA256_RE.test(raw.sha256_authenticode) ? raw.sha256_authenticode : '';
      if (!sha || allowedHashes.has(sha)) continue;
      key = `h|${sha}`;
      kind = 'hash';
      const sha1 = typeof raw.sha1_authenticode === 'string' && SHA1_RE.test(raw.sha1_authenticode) ? raw.sha1_authenticode : '';
      rule = { id: suggestionId('hash', fileName || sha.slice(0, 12)), sha256: sha, ...(sha1 ? { sha1 } : {}), ...(fileName ? { file_name: fileName } : {}) };
    }
    let g = groups.get(key);
    if (!g) {
      g = { s: { key: sha256Hex(key).slice(0, 16), kind, rule, devices: 0, events: 0, example_paths: [] }, devices: new Set() };
      groups.set(key, g);
    }
    g.s.events++;
    g.devices.add(r.device_id);
    if (r.file_path && g.s.example_paths.length < 3 && !g.s.example_paths.includes(r.file_path)) g.s.example_paths.push(r.file_path.slice(0, 260));
  }
  const out = [...groups.values()].map((g) => ({ ...g.s, devices: g.devices.size }));
  out.sort((a, b) => b.devices - a.devices || b.events - a.events || a.key.localeCompare(b.key));
  // Unique rule ids within the batch.
  const used = new Set<string>();
  for (const s of out) {
    let id = s.rule.id;
    for (let i = 2; used.has(xmlId(id)); i++) id = `${s.rule.id.slice(0, 60)}-${i}`;
    s.rule.id = id;
    used.add(xmlId(id));
  }
  return out.slice(0, max);
}

/**
 * Server-side evaluator of SecurityIQ's Sigma-style behaviour rules
 * (securityiq.detection-rule/v1, docs/agent/DETECTION-CONTENT.md).
 *
 * The SAME specification as the agent's Go evaluator
 * (agent/securityiq-agent/internal/detrules): same validator limits, same
 * closed field catalogue, same derived fields, same portable regex subset,
 * same condition grammar and the same correlation state machine. CI runs
 * every library test case and the shared conformance vectors through both,
 * so a divergence fails the build. Pure: no I/O, no clock unless passed in.
 *
 * Rules are data. Nothing here evaluates code, a script or a query string.
 */

// ── Limits (DETECTION-CONTENT.md 2; identical to the Go constants) ──────────
export const LIMITS = {
  title: 120, description: 1000, selections: 16, valuesPerKey: 64, keysPerObject: 16, objectsPerSel: 16, valueLen: 256,
  condition: 512, conditionDepth: 8, eventTypes: 4, falsePositives: 5, timespan: 600, gte: 1000, groupBy: 3, sequence: 4,
  groups: 1024, groupEntries: 256, input: 8192, regex: 256, rules: 2000, exceptions: 5000, setBytes: 4 * 1024 * 1024,
} as const;

export const TACTICS = ['reconnaissance', 'resource_development', 'initial_access', 'execution', 'persistence',
  'privilege_escalation', 'defense_evasion', 'credential_access', 'discovery', 'lateral_movement', 'collection',
  'command_and_control', 'exfiltration', 'impact'] as const;

export const EVENT_TYPES = ['process_start', 'image_load', 'file_create', 'file_modify', 'file_delete', 'file_rename',
  'registry_set', 'registry_delete', 'network_connect', 'dns_query', 'logon'] as const;

export const RULE_SET_FORMAT = 'securityiq.detection-rules/v1';

type Kind = 'text' | 'number' | 'bool';
export const FIELDS: Record<string, Kind> = {
  event_type: 'text', user_name: 'text',
  'process.process_name': 'text', 'process.process_path': 'text', 'process.command_line': 'text',
  'process.parent_name': 'text', 'process.parent_path': 'text', 'process.signer': 'text',
  'process.process_sha256': 'text', 'process.pid': 'number', 'process.ppid': 'number', 'process.encoded_command': 'text',
  'file.file_path': 'text', 'file.old_file_path': 'text', 'file.file_hash': 'text', 'file.file_size': 'number',
  'registry.registry_key': 'text', 'registry.registry_value': 'text', 'registry.registry_data': 'text',
  'network.protocol': 'text', 'network.direction': 'text', 'network.source_ip': 'text', 'network.source_port': 'number',
  'network.destination_ip': 'text', 'network.destination_port': 'number', 'network.domain': 'text',
  'network.domain_length': 'number', 'network.domain_max_label': 'number', 'network.domain_entropy': 'number',
  'network.domain_digit_ratio': 'number',
  'raw.outcome': 'text', 'raw.logon_type': 'text', 'raw.failure_reason': 'text', 'raw.account_class': 'text',
  'raw.remote_host': 'text', 'raw.workstation': 'text', 'raw.auth_package': 'text', 'raw.elevated': 'bool',
  'raw.repeat_count': 'number',
};

const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const PLATFORMS = ['windows', 'linux', 'darwin'];
const ID_RE = /^SIQ-(WIN|LNX|ANY)-[A-Z][A-Z0-9]{1,5}-[0-9]{3}$/;
const TECHNIQUE_RE = /^T[0-9]{4}(\.[0-9]{3})?$/;
const SEL_NAME_RE = /^[a-z][a-z0-9_]{0,39}$/;
const VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/;
const EXC_ID_RE = /^[0-9A-Za-z][0-9A-Za-z_-]{0,63}$/;
const RESERVED = new Set(['them', 'and', 'or', 'not', 'of', 'all', 'any']);
const MODIFIERS = new Set(['contains', 'startswith', 'endswith', 're', 'gt', 'gte', 'lt', 'lte', 'exists', 'all', 'cased']);

/** The agent event shape (CONTRACTS.md), as the engine reads it. */
export interface EngineEvent {
  event_key?: string;
  event_type: string;
  severity?: string;
  occurred_at: Date;
  device_id?: string;
  user_name?: string | null;
  module?: string | null;
  process?: Record<string, any> | null;
  file?: Record<string, any> | null;
  registry?: Record<string, any> | null;
  network?: Record<string, any> | null;
  raw_event?: Record<string, any> | null;
}

export class RuleError extends Error {}

// ── helpers ──────────────────────────────────────────────────────────────────
export function asciiLower(s: string): string {
  return /[A-Z]/.test(s) ? s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32)) : s;
}
const trimInput = (s: string) => (s.length > LIMITS.input ? s.slice(0, LIMITS.input) : s);
const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);
const bytes = (s: string) => Buffer.byteLength(s, 'utf8');

function validText(s: unknown, max: number): boolean {
  if (typeof s !== 'string' || s === '' || bytes(s) > max) return false;
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if (c < 0x20 && c !== 0x0a && c !== 0x09) return false;
  }
  return true;
}

function onlyKeys(o: Record<string, any>, allowed: string[], where: string) {
  for (const k of Object.keys(o)) if (!allowed.includes(k)) throw new RuleError(`${where}: json: unknown field "${k}"`);
}

export function formatNumber(n: number): string { return String(n); }

// ── field values ─────────────────────────────────────────────────────────────
export interface Value { ok: boolean; isNum?: boolean; num?: number; text: string }
const NONE: Value = { ok: false, text: '' };
const textValue = (s: unknown): Value => (typeof s === 'string' && s !== '' ? { ok: true, text: trimInput(s) } : NONE);
const numValue = (n: number): Value => ({ ok: true, isNum: true, num: n, text: formatNumber(n) });
const posNum = (v: unknown): Value => (typeof v === 'number' && Number.isFinite(v) && v !== 0 ? numValue(v) : NONE);

function rawValue(v: unknown): Value {
  if (typeof v === 'string') return textValue(v);
  if (typeof v === 'boolean') return { ok: true, text: v ? 'true' : 'false' };
  if (typeof v === 'number' && Number.isFinite(v)) return numValue(v);
  return NONE;
}

const POWERSHELL = new Set(['powershell.exe', 'pwsh.exe', 'powershell_ise.exe', 'powershell', 'pwsh']);
const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function baseName(p: string): string {
  const i = Math.max(p.lastIndexOf('/'), p.lastIndexOf('\\'));
  return asciiLower(i >= 0 ? p.slice(i + 1) : p);
}

function isEncodedFlag(tok: string): boolean {
  if (tok.length < 2 || (tok[0] !== '-' && tok[0] !== '/')) return false;
  const name = asciiLower(tok.slice(1));
  return name === 'ec' || 'encodedcommand'.startsWith(name);
}

/** PowerShell's -EncodedCommand argument decoded (UTF-16LE base64). */
export function encodedCommand(name: unknown, cmd: unknown): Value {
  if (typeof name !== 'string' || typeof cmd !== 'string' || !POWERSHELL.has(baseName(name)) || cmd === '') return NONE;
  const toks = trimInput(cmd).split(/\s+/).filter((t) => t !== '');
  const unquote = (t: string) => t.replace(/^["']+|["']+$/g, '');
  for (let i = 0; i + 1 < toks.length; i++) {
    if (!isEncodedFlag(unquote(toks[i]))) continue;
    const arg = unquote(toks[i + 1]);
    if (arg.length % 4 !== 0 || !B64_RE.test(arg)) return NONE;
    let raw = Buffer.from(arg, 'base64');
    if (raw.length === 0 || raw.length % 2 !== 0) return NONE;
    if (raw.length > LIMITS.input) raw = raw.subarray(0, LIMITS.input);
    return textValue(raw.toString('utf16le'));
  }
  return NONE;
}

const round2 = (f: number) => Math.round(f * 100) / 100;

interface DomainStats { ok: boolean; length: number; maxLabel: number; entropy: number; digitRatio: number }
export function domainStats(input: unknown): DomainStats {
  const none = { ok: false, length: 0, maxLabel: 0, entropy: 0, digitRatio: 0 };
  if (typeof input !== 'string') return none;
  let d = asciiLower(input.trim());
  if (d.endsWith('.')) d = d.slice(0, -1);
  if (d === '' || d.length > 253 * 4) return none;
  let longest = '';
  for (const l of d.split('.')) if (l.length > longest.length) longest = l;
  if (longest === '') return none;
  const counts = new Map<number, number>();
  let digits = 0;
  for (let i = 0; i < longest.length; i++) {
    const c = longest.charCodeAt(i);
    counts.set(c, (counts.get(c) ?? 0) + 1);
    if (c >= 48 && c <= 57) digits++;
  }
  const n = longest.length;
  let ent = 0;
  for (const c of [...counts.keys()].sort((a, b) => a - b)) {
    const p = counts.get(c)! / n;
    ent -= p * Math.log2(p);
  }
  return { ok: true, length: d.length, maxLabel: n, entropy: round2(ent), digitRatio: round2(digits / n) };
}

/** One field of an event, as both engines compute it. */
export function fieldValue(e: EngineEvent, field: string, cache: Record<string, any> = {}): Value {
  if (field === 'event_type') return textValue(e.event_type);
  if (field === 'user_name') return textValue(e.user_name);
  const [group, name] = [field.slice(0, field.indexOf('.')), field.slice(field.indexOf('.') + 1)];
  switch (group) {
    case 'process': {
      const p = e.process;
      if (!isObj(p)) return NONE;
      if (name === 'pid' || name === 'ppid') return posNum(p[name]);
      if (name === 'encoded_command') {
        if (!('enc' in cache)) cache.enc = encodedCommand(p.process_name, p.command_line);
        return cache.enc;
      }
      return textValue(p[name]);
    }
    case 'file': {
      const f = e.file;
      if (!isObj(f)) return NONE;
      return name === 'file_size' ? posNum(f.file_size) : textValue(f[name]);
    }
    case 'registry': return isObj(e.registry) ? textValue(e.registry[name]) : NONE;
    case 'network': {
      const n = e.network;
      if (!isObj(n)) return NONE;
      if (name === 'source_port' || name === 'destination_port') return posNum(n[name]);
      if (name.startsWith('domain_')) {
        if (!('dom' in cache)) cache.dom = domainStats(n.domain);
        const s: DomainStats = cache.dom;
        if (!s.ok) return NONE;
        return numValue(name === 'domain_length' ? s.length : name === 'domain_max_label' ? s.maxLabel
          : name === 'domain_entropy' ? s.entropy : s.digitRatio);
      }
      return textValue(n[name]);
    }
    case 'raw': {
      const r = e.raw_event;
      if (!isObj(r) || !(name in r) || r[name] === null || r[name] === undefined) return NONE;
      return rawValue(r[name]);
    }
  }
  return NONE;
}

// ── portable regex subset (identical scan to regex.go) ──────────────────────
const isHex = (c: string) => /^[0-9a-fA-F]$/.test(c);
const PLAIN_ESC = new Set(['d', 'D', 'w', 'W', 's', 'S', 'b', 'B', 't', 'n', 'r']);
const LITERAL_ESC = new Set(['.', '\\', '/', '-', '(', ')', '[', ']', '{', '}', '*', '+', '?', '|', '^', '$']);

function checkRepeat(s: string) {
  const m = /^([0-9]{1,3})(,([0-9]{0,3}))?$/.exec(s);
  if (!m) throw new RuleError(`repetition {${s}} must be {n}, {n,} or {n,m}`);
  const n = Number(m[1]);
  if (n > 100) throw new RuleError('repetition bound above 100');
  if (m[3] !== undefined && m[3] !== '') {
    const mm = Number(m[3]);
    if (mm > 100 || mm < n) throw new RuleError(`repetition {${s}}: m must be n-100`);
  }
}

export function checkPortableRegex(p: string): void {
  if (typeof p !== 'string' || p === '' || p.length > LIMITS.regex) throw new RuleError(`regular expression must be 1-${LIMITS.regex} characters`);
  for (let i = 0; i < p.length; i++) {
    const c = p.charCodeAt(i);
    if (c < 0x20 || c > 0x7e) throw new RuleError('regular expression must be printable ASCII');
  }
  const stack: boolean[] = [false];
  let inClass = false, lastAtomGroup = false, lastGroupHasQ = false, prevQuant = false, canQuantify = false;
  const markQ = () => { stack[stack.length - 1] = true; };
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    if (c === '\\') {
      if (i + 1 >= p.length) throw new RuleError('regular expression ends with a backslash');
      const n = p[i + 1];
      if (n === 'x') {
        if (i + 3 >= p.length || !isHex(p[i + 2]) || !isHex(p[i + 3])) throw new RuleError('\\x needs two hex digits');
        i += 3;
      } else if (inClass && (n === 'b' || n === 'B')) {
        throw new RuleError('\\b inside a character class is not portable');
      } else if (PLAIN_ESC.has(n) || LITERAL_ESC.has(n)) {
        i++;
      } else {
        throw new RuleError(`escape \\${n} is not allowed (portable subset)`);
      }
      if (!inClass) { canQuantify = !(n === 'b' || n === 'B'); lastAtomGroup = false; prevQuant = false; }
      continue;
    }
    if (inClass) {
      if (c === '[') {
        if (i + 1 < p.length && [':', '=', '.'].includes(p[i + 1])) throw new RuleError('POSIX character classes are not portable');
        throw new RuleError('an unescaped [ inside a character class is not portable');
      }
      if (c === ']') { inClass = false; canQuantify = true; lastAtomGroup = false; prevQuant = false; }
      continue;
    }
    switch (c) {
      case '[':
        if (i + 1 < p.length && p[i + 1] === ']') throw new RuleError('empty character class');
        if (i + 2 < p.length && p[i + 1] === '^' && p[i + 2] === ']') throw new RuleError('[^] is not portable');
        inClass = true;
        break;
      case '(':
        if (i + 1 < p.length && p[i + 1] === '?') {
          if (i + 2 < p.length && p[i + 2] === ':') i += 2;
          else throw new RuleError('only (?: groups are allowed: no flags, look-around or named groups');
        }
        stack.push(false);
        canQuantify = false; lastAtomGroup = false; prevQuant = false;
        break;
      case ')': {
        if (stack.length === 1) throw new RuleError('unbalanced )');
        const hasQ = stack.pop()!;
        if (hasQ) markQ();
        canQuantify = true; lastAtomGroup = true; lastGroupHasQ = hasQ; prevQuant = false;
        break;
      }
      case '*': case '+': case '?': case '{': {
        if (c === '?' && prevQuant) { prevQuant = false; continue; }
        if (c === '{') {
          let j = i + 1;
          while (j < p.length && p[j] !== '}') j++;
          if (j >= p.length) throw new RuleError('unterminated {');
          checkRepeat(p.slice(i + 1, j));
          i = j;
        }
        if (!canQuantify || prevQuant) throw new RuleError('quantifier without a quantifiable atom');
        if (lastAtomGroup && lastGroupHasQ) throw new RuleError('a quantified group must not contain a quantifier (nested repetition)');
        markQ();
        prevQuant = true; canQuantify = false;
        break;
      }
      case '|': case '^': case '$':
        canQuantify = false; lastAtomGroup = false; prevQuant = false;
        break;
      case '}': case ']':
        throw new RuleError(`unescaped ${c}`);
      default:
        canQuantify = true; lastAtomGroup = false; prevQuant = false;
    }
  }
  if (inClass) throw new RuleError('unterminated character class');
  if (stack.length !== 1) throw new RuleError('unbalanced (');
  try { new RegExp(p); } catch (err) { throw new RuleError(`regular expression: ${(err as Error).message}`); }
}

// ── condition (identical grammar to cond.go) ────────────────────────────────
type Node =
  | { op: 'sel'; sel: number }
  | { op: 'not'; kid: Node }
  | { op: 'and' | 'or'; kids: Node[] }
  | { op: 'any' | 'all'; sels: number[] };

function evalNode(n: Node, sel: boolean[]): boolean {
  switch (n.op) {
    case 'sel': return sel[n.sel];
    case 'not': return !evalNode(n.kid, sel);
    case 'and': return n.kids.every((k) => evalNode(k, sel));
    case 'or': return n.kids.some((k) => evalNode(k, sel));
    case 'any': return n.sels.some((i) => sel[i]);
    case 'all': return n.sels.every((i) => sel[i]);
  }
}

function tokenize(s: string): string[] {
  const out: string[] = [];
  let i = 0;
  const word = (c: string) => /[a-z0-9_*]/.test(c);
  while (i < s.length) {
    const c = s[i];
    if (c === ' ' || c === '\t' || c === '\n') { i++; continue; }
    if (c === '(' || c === ')') { out.push(c); i++; continue; }
    if (word(c)) {
      let j = i;
      while (j < s.length && word(s[j])) j++;
      out.push(s.slice(i, j));
      i = j;
      continue;
    }
    throw new RuleError(`condition: unexpected character ${JSON.stringify(c)}`);
  }
  if (out.length > 128) throw new RuleError('condition: more than 128 tokens');
  return out;
}

function parseCondition(s: unknown, names: string[]): { node: Node; used: Set<number> } {
  if (typeof s !== 'string' || s === '' || s.length > LIMITS.condition) throw new RuleError(`condition must be 1-${LIMITS.condition} characters`);
  const toks = tokenize(s);
  const index = new Map(names.map((n, i) => [n, i]));
  const used = new Set<number>();
  let pos = 0, depth = 0;
  const peek = () => (pos < toks.length ? toks[pos] : '');
  const or = (): Node => {
    const kids = [and()];
    while (peek() === 'or') { pos++; kids.push(and()); }
    return kids.length === 1 ? kids[0] : { op: 'or', kids };
  };
  const and = (): Node => {
    const kids = [not()];
    while (peek() === 'and') { pos++; kids.push(not()); }
    return kids.length === 1 ? kids[0] : { op: 'and', kids };
  };
  const not = (): Node => {
    if (peek() === 'not') {
      pos++; depth++;
      if (depth > LIMITS.conditionDepth * 2) throw new RuleError('condition nests too deeply');
      const kid = not();
      depth--;
      return { op: 'not', kid };
    }
    return atom();
  };
  const atom = (): Node => {
    const t = peek();
    if (t === '') throw new RuleError('condition ends early');
    if (t === '(') {
      pos++; depth++;
      if (depth > LIMITS.conditionDepth) throw new RuleError(`condition nests deeper than ${LIMITS.conditionDepth}`);
      const n = or();
      if (peek() !== ')') throw new RuleError('condition: missing )');
      pos++; depth--;
      return n;
    }
    if (t === '1' || t === 'all' || t === 'any') {
      if (pos + 1 >= toks.length || toks[pos + 1] !== 'of' || pos + 2 >= toks.length) throw new RuleError(`condition: "${t}" needs 'of <pattern>'`);
      const pat = toks[pos + 2];
      pos += 3;
      const sels: number[] = [];
      names.forEach((n, i) => {
        if (pat === 'them' || (pat.endsWith('*') && n.startsWith(pat.slice(0, -1))) || n === pat) sels.push(i);
      });
      if (!sels.length) throw new RuleError(`condition: pattern "${pat}" matches no selection`);
      sels.forEach((i) => used.add(i));
      return { op: t === 'all' ? 'all' : 'any', sels };
    }
    if ([')', 'and', 'or', 'of', 'them'].includes(t)) throw new RuleError(`condition: unexpected "${t}"`);
    if (t.includes('*')) throw new RuleError(`condition: wildcard "${t}" only after '1 of' or 'all of'`);
    const i = index.get(t);
    if (i === undefined) throw new RuleError(`condition names unknown selection "${t}"`);
    pos++;
    used.add(i);
    return { op: 'sel', sel: i };
  };
  const node = or();
  if (pos !== toks.length) throw new RuleError(`condition: unexpected "${toks[pos]}"`);
  return { node, used };
}

// ── rules ────────────────────────────────────────────────────────────────────
export interface Correlation {
  type: 'event_count' | 'value_count' | 'temporal_ordered';
  group_by?: string[]; timespan_s: number; gte?: number; field?: string; weight_field?: string; sequence?: string[];
}
export interface Rule {
  id: string; title: string; description: string; version: number; platforms: string[];
  attack: { tactic: string; technique: string; technique_name: string };
  severity: 'critical' | 'high' | 'medium' | 'low'; confidence: number;
  logsource: { event_types: string[] }; detection: Record<string, any>; correlation?: Correlation;
  falsepositives: string[]; supersedes?: string[]; test: string; lifecycle?: 'shadow' | 'active';
}

interface Matcher {
  field: string; op: string; all: boolean; cased: boolean; texts: string[]; nums: number[]; res: RegExp[]; exists: boolean;
}
interface Selection { name: string; objects: Matcher[][] }

export interface Compiled {
  rule: Rule;
  types: Set<string>;
  selections: Selection[];
  cond: Node;
  seqIdx: number[];
}

const RULE_KEYS = ['id', 'title', 'description', 'version', 'platforms', 'attack', 'severity', 'confidence', 'logsource', 'detection',
  'correlation', 'falsepositives', 'supersedes', 'test', 'lifecycle'];

function validateHeader(r: any) {
  const id = typeof r.id === 'string' ? r.id : '';
  const bad = (m: string) => new RuleError(`rule ${id}: ${m}`);
  if (!ID_RE.test(id)) throw new RuleError(`rule id ${JSON.stringify(r.id)} must match ${ID_RE.source}`);
  if (!validText(r.title, LIMITS.title)) throw bad(`title must be 1-${LIMITS.title} printable characters`);
  if (!validText(r.description, LIMITS.description)) throw bad(`description must be 1-${LIMITS.description} printable characters`);
  if (!Number.isInteger(r.version) || r.version < 1 || r.version > 100000) throw bad('version must be an integer from 1');
  if (!Array.isArray(r.platforms) || r.platforms.length === 0 || r.platforms.length > 3) throw bad('platforms must list 1-3 of windows, linux, darwin');
  if (new Set(r.platforms).size !== r.platforms.length || r.platforms.some((p: unknown) => !PLATFORMS.includes(p as string))) throw bad('invalid or repeated platform');
  if (!isObj(r.attack)) throw bad('attack is required');
  onlyKeys(r.attack, ['tactic', 'technique', 'technique_name'], `rule ${id} attack`);
  if (!(TACTICS as readonly string[]).includes(r.attack.tactic)) throw bad(`attack.tactic ${JSON.stringify(r.attack.tactic)} is not an ATT&CK enterprise tactic`);
  if (typeof r.attack.technique !== 'string' || !TECHNIQUE_RE.test(r.attack.technique)) throw bad('attack.technique must look like T1059 or T1059.001');
  if (!validText(r.attack.technique_name, LIMITS.title)) throw bad('attack.technique_name is required');
  if (!SEVERITIES.includes(r.severity)) throw bad('severity must be critical, high, medium or low');
  if (typeof r.confidence !== 'number' || !(r.confidence >= 0.05 && r.confidence <= 1) || Math.abs(Math.round(r.confidence * 100) - r.confidence * 100) > 1e-9) {
    throw bad('confidence must be 0.05-1.00 with two decimals at most');
  }
  if (!isObj(r.logsource)) throw bad('logsource is required');
  onlyKeys(r.logsource, ['event_types'], `rule ${id} logsource`);
  const types = r.logsource.event_types;
  if (!Array.isArray(types) || types.length === 0 || types.length > LIMITS.eventTypes) throw bad(`logsource.event_types must list 1-${LIMITS.eventTypes} event types`);
  if (new Set(types).size !== types.length || types.some((t: unknown) => !(EVENT_TYPES as readonly string[]).includes(t as string))) throw bad('invalid or repeated logsource event type');
  if (!Array.isArray(r.falsepositives) || r.falsepositives.length === 0 || r.falsepositives.length > LIMITS.falsePositives) throw bad(`falsepositives must hold 1-${LIMITS.falsePositives} notes`);
  if (r.falsepositives.some((f: unknown) => !validText(f, LIMITS.description))) throw bad('falsepositives notes must be printable text');
  if (r.supersedes !== undefined && (!Array.isArray(r.supersedes) || r.supersedes.some((s: unknown) => typeof s !== 'string' || !/^R-EDR-[0-9]{3}$/.test(s)))) {
    throw bad('supersedes entries must be R-EDR-nnn');
  }
  if (r.test !== id) throw bad(`test must name the rule's own test case (${id})`);
  if (r.lifecycle !== undefined && r.lifecycle !== 'shadow' && r.lifecycle !== 'active') throw bad('lifecycle must be shadow or active');
}

function scalarList(v: unknown, key: string): unknown[] {
  const vals = Array.isArray(v) ? v : [v];
  if (vals.length === 0 || vals.length > LIMITS.valuesPerKey) throw new RuleError(`${key}: 1-${LIMITS.valuesPerKey} values`);
  return vals;
}

function compileMatcher(key: string, raw: unknown): Matcher {
  const parts = key.split('|');
  const field = parts[0];
  const kind = FIELDS[field];
  if (!kind) throw new RuleError(`field "${field}" is not in the catalogue`);
  const m: Matcher = { field, op: 'equals', all: false, cased: false, texts: [], nums: [], res: [], exists: false };
  let opSet = false;
  const seen = new Set<string>();
  for (const mod of parts.slice(1)) {
    if (!MODIFIERS.has(mod) || seen.has(mod)) throw new RuleError(`${key}: invalid or repeated modifier "${mod}"`);
    seen.add(mod);
    if (mod === 'all') m.all = true;
    else if (mod === 'cased') m.cased = true;
    else {
      if (opSet) throw new RuleError(`${key}: only one comparison modifier`);
      m.op = mod; opSet = true;
    }
  }
  const vals = scalarList(raw, key);
  if (m.all && vals.length < 2) throw new RuleError(`${key}: |all needs at least two values`);
  if (m.op === 'exists') {
    if (vals.length !== 1 || typeof vals[0] !== 'boolean' || m.all || m.cased) throw new RuleError(`${key}: exists takes one boolean`);
    m.exists = vals[0] as boolean;
    return m;
  }
  if (['gt', 'gte', 'lt', 'lte'].includes(m.op)) {
    if (kind !== 'number') throw new RuleError(`${key}: numeric comparison on a non-numeric field`);
    if (m.cased) throw new RuleError(`${key}: cased applies to text only`);
    for (const v of vals) {
      if (typeof v !== 'number' || !Number.isFinite(v)) throw new RuleError(`${key}: numeric comparison needs numbers`);
      m.nums.push(v);
    }
    return m;
  }
  for (const v of vals) {
    let t: string;
    if (typeof v === 'string') t = v;
    else if (typeof v === 'number' && Number.isFinite(v)) {
      if (m.op !== 'equals') throw new RuleError(`${key}: text modifiers need text values`);
      t = formatNumber(v);
    } else if (typeof v === 'boolean') {
      if (m.op !== 'equals') throw new RuleError(`${key}: text modifiers need text values`);
      t = v ? 'true' : 'false';
    } else throw new RuleError(`${key}: values must be strings, numbers or booleans`);
    if (t === '' || bytes(t) > LIMITS.valueLen) throw new RuleError(`${key}: values must be 1-${LIMITS.valueLen} characters`);
    if (m.op === 're') {
      try { checkPortableRegex(t); } catch (err) { throw new RuleError(`${key}: ${(err as Error).message}`); }
      m.res.push(new RegExp(t, m.cased ? '' : 'i'));
      continue;
    }
    m.texts.push(m.cased ? t : asciiLower(t));
  }
  return m;
}

function compileSelection(name: string, raw: unknown): Selection {
  let objs: unknown[];
  if (Array.isArray(raw)) {
    if (raw.length === 0 || raw.length > LIMITS.objectsPerSel) throw new RuleError(`a list needs 1-${LIMITS.objectsPerSel} objects`);
    objs = raw;
  } else objs = [raw];
  const objects: Matcher[][] = [];
  for (const o of objs) {
    if (!isObj(o)) throw new RuleError('must be an object or a list of objects');
    const keys = Object.keys(o).sort();
    if (keys.length === 0 || keys.length > LIMITS.keysPerObject) throw new RuleError(`an object needs 1-${LIMITS.keysPerObject} keys`);
    objects.push(keys.map((k) => compileMatcher(k, o[k])));
  }
  return { name, objects };
}

function compileCorrelation(c: Compiled, cr: any, names: string[], used: Set<number>) {
  if (!isObj(cr)) throw new RuleError('must be an object');
  onlyKeys(cr, ['type', 'group_by', 'timespan_s', 'gte', 'field', 'weight_field', 'sequence'], 'correlation');
  const ts = cr.timespan_s ?? 0, gte = cr.gte ?? 0;
  if (!Number.isInteger(ts) || ts < 1 || ts > LIMITS.timespan) throw new RuleError(`timespan_s must be 1-${LIMITS.timespan}`);
  if (cr.gte !== undefined && !Number.isInteger(cr.gte)) throw new RuleError('gte must be an integer');
  const groupBy = cr.group_by ?? [];
  if (!Array.isArray(groupBy) || groupBy.length > LIMITS.groupBy) throw new RuleError(`group_by holds at most ${LIMITS.groupBy} fields`);
  for (const f of groupBy) if (typeof f !== 'string' || !FIELDS[f]) throw new RuleError(`group_by field ${JSON.stringify(f)} is not in the catalogue`);
  const seq = cr.sequence ?? [];
  if (!Array.isArray(seq)) throw new RuleError('sequence must be a list');
  const field = cr.field ?? '', weight = cr.weight_field ?? '';
  switch (cr.type) {
    case 'event_count':
      if (gte < 2 || gte > LIMITS.gte) throw new RuleError(`gte must be 2-${LIMITS.gte}`);
      if (field !== '' || seq.length > 0) throw new RuleError('event_count takes no field or sequence');
      if (weight !== '' && FIELDS[weight] !== 'number') throw new RuleError('weight_field must be a numeric catalogue field');
      break;
    case 'value_count':
      if (gte < 2 || gte > LIMITS.gte) throw new RuleError(`gte must be 2-${LIMITS.gte}`);
      if (!FIELDS[field]) throw new RuleError(`field ${JSON.stringify(field)} is not in the catalogue`);
      if (seq.length > 0 || weight !== '') throw new RuleError('value_count takes no sequence or weight_field');
      break;
    case 'temporal_ordered':
      if (seq.length < 2 || seq.length > LIMITS.sequence) throw new RuleError(`sequence must name 2-${LIMITS.sequence} selections`);
      if (gte !== 0 || field !== '' || weight !== '') throw new RuleError('temporal_ordered takes no gte, field or weight_field');
      for (const s of seq) {
        const idx = names.indexOf(s);
        if (idx < 0) throw new RuleError(`sequence names unknown selection ${JSON.stringify(s)}`);
        used.add(idx);
        c.seqIdx.push(idx);
      }
      break;
    default:
      throw new RuleError('type must be event_count, value_count or temporal_ordered');
  }
}

/** Validate a rule completely and compile it. Throws RuleError. */
export function compileRule(input: unknown): Compiled {
  if (!isObj(input)) throw new RuleError('rule must be an object');
  onlyKeys(input, RULE_KEYS, 'rule');
  const r = input as Rule;
  validateHeader(r);
  const bad = (m: string) => new RuleError(`rule ${r.id}: ${m}`);
  if (!isObj(r.detection)) throw bad('detection must be an object of selections and a condition');
  if (!('condition' in r.detection)) throw bad('detection.condition is required');
  if (typeof r.detection.condition !== 'string') throw bad('detection.condition must be a string');
  const names = Object.keys(r.detection).filter((k) => k !== 'condition').sort();
  if (names.length === 0 || names.length > LIMITS.selections) throw bad(`detection needs 1-${LIMITS.selections} selections`);
  const c: Compiled = { rule: r, types: new Set(r.logsource.event_types), selections: [], cond: { op: 'sel', sel: 0 }, seqIdx: [] };
  for (const name of names) {
    if (!SEL_NAME_RE.test(name) || RESERVED.has(name)) throw bad(`invalid selection name "${name}"`);
    try { c.selections.push(compileSelection(name, r.detection[name])); } catch (err) { throw bad(`selection ${name}: ${(err as Error).message}`); }
  }
  let parsed;
  try { parsed = parseCondition(r.detection.condition, names); } catch (err) { throw bad((err as Error).message); }
  c.cond = parsed.node;
  if (r.correlation !== undefined) {
    try { compileCorrelation(c, r.correlation, names, parsed.used); } catch (err) { throw bad(`correlation: ${(err as Error).message}`); }
  }
  names.forEach((n, i) => { if (!parsed.used.has(i)) throw bad(`selection ${n} is not used by the condition or the sequence`); });
  return c;
}

/** A library rule: valid and without a lifecycle. */
export function parseRule(input: unknown): Compiled {
  const c = compileRule(input);
  if (c.rule.lifecycle !== undefined) throw new RuleError(`rule ${c.rule.id}: lifecycle is only allowed inside a rule set`);
  return c;
}

function matchOne(m: Matcher, e: EngineEvent, cache: Record<string, any>): boolean {
  const v = fieldValue(e, m.field, cache);
  if (m.op === 'exists') return v.ok === m.exists;
  if (!v.ok) return false;
  const combine = (n: number, f: (i: number) => boolean) => {
    if (m.all) { for (let i = 0; i < n; i++) if (!f(i)) return false; return true; }
    for (let i = 0; i < n; i++) if (f(i)) return true;
    return false;
  };
  switch (m.op) {
    case 'gt': case 'gte': case 'lt': case 'lte': {
      if (!v.isNum) return false;
      const x = v.num!;
      return combine(m.nums.length, (i) => (m.op === 'gt' ? x > m.nums[i] : m.op === 'gte' ? x >= m.nums[i] : m.op === 'lt' ? x < m.nums[i] : x <= m.nums[i]));
    }
    case 're': return combine(m.res.length, (i) => m.res[i].test(v.text));
  }
  const t = m.cased ? v.text : asciiLower(v.text);
  return combine(m.texts.length, (i) => {
    switch (m.op) {
      case 'contains': return t.includes(m.texts[i]);
      case 'startswith': return t.startsWith(m.texts[i]);
      case 'endswith': return t.endsWith(m.texts[i]);
    }
    return t === m.texts[i];
  });
}

const matchSelection = (s: Selection, e: EngineEvent, cache: Record<string, any>) =>
  s.objects.some((obj) => obj.every((m) => matchOne(m, e, cache)));

// ── engine ───────────────────────────────────────────────────────────────────
export interface Hit { rule: Compiled; anchor: EngineEvent; count: number; group: string }

interface Entry { t: number; weight: number; value: string }
interface GroupState { key: string; lastSeen: number; seq: number; entries: Entry[]; cooldown: number; progress: number; start: number }
interface RuleState { groups: Map<string, GroupState>; seq: number }

/** Evaluates a fixed list of compiled rules for one platform (one device's stream). */
export class Engine {
  readonly rules: Compiled[] = [];
  private readonly state: RuleState[] = [];

  constructor(readonly platform: string, rules: Compiled[]) {
    for (const c of rules) {
      if (!c.rule.platforms.includes(platform)) continue;
      this.rules.push(c);
      this.state.push({ groups: new Map(), seq: 0 });
    }
  }

  types(): Set<string> {
    const out = new Set<string>();
    for (const c of this.rules) c.types.forEach((t) => out.add(t));
    return out;
  }

  evaluate(e: EngineEvent): Hit[] {
    const hits: Hit[] = [];
    const cache: Record<string, any> = {};
    this.rules.forEach((c, i) => {
      if (!c.types.has(e.event_type)) return;
      const sel = c.selections.map((s) => matchSelection(s, e, cache));
      if (!evalNode(c.cond, sel)) return;
      if (!c.rule.correlation) { hits.push({ rule: c, anchor: e, count: 0, group: '' }); return; }
      const h = this.correlate(i, c, e, sel, cache);
      if (h) hits.push(h);
    });
    return hits;
  }

  private group(rs: RuleState, key: string, t: number): GroupState {
    const g = rs.groups.get(key);
    if (g) return g;
    if (rs.groups.size >= LIMITS.groups) {
      let victim: GroupState | null = null;
      for (const x of rs.groups.values()) {
        if (!victim || x.lastSeen < victim.lastSeen || (x.lastSeen === victim.lastSeen && x.seq < victim.seq)) victim = x;
      }
      rs.groups.delete(victim!.key);
    }
    rs.seq++;
    const n: GroupState = { key, lastSeen: t, seq: rs.seq, entries: [], cooldown: -Infinity, progress: 0, start: 0 };
    rs.groups.set(key, n);
    return n;
  }

  private correlate(i: number, c: Compiled, e: EngineEvent, sel: boolean[], cache: Record<string, any>): Hit | null {
    const cr = c.rule.correlation!;
    const t = e.occurred_at.getTime();
    const span = cr.timespan_s * 1000;
    const key = (cr.group_by ?? []).map((f) => { const v = fieldValue(e, f, cache); return v.ok ? asciiLower(v.text) : ''; }).join('\x1f');
    const g = this.group(this.state[i], key, t);
    if (t > g.lastSeen) g.lastSeen = t;
    if (t < g.cooldown) return null;
    if (cr.type === 'temporal_ordered') {
      if (g.progress > 0 && t - g.start > span) g.progress = 0;
      if (!sel[c.seqIdx[g.progress]]) return null;
      if (g.progress === 0) g.start = t;
      g.progress++;
      if (g.progress < c.seqIdx.length) return null;
      const n = g.progress;
      g.progress = 0;
      g.cooldown = t + span;
      return { rule: c, anchor: e, count: n, group: key };
    }
    let cut = 0;
    while (cut < g.entries.length && g.entries[cut].t < t - span) cut++;
    g.entries = g.entries.slice(cut);
    const en: Entry = { t, weight: 1, value: '' };
    if (cr.type === 'event_count' && cr.weight_field) {
      const v = fieldValue(e, cr.weight_field, cache);
      if (v.ok && v.isNum && v.num! > 0) en.weight = 1 + Math.trunc(Math.min(v.num!, LIMITS.gte));
    }
    if (cr.type === 'value_count') {
      const v = fieldValue(e, cr.field!, cache);
      if (!v.ok) return null;
      en.value = asciiLower(v.text);
    }
    g.entries.push(en);
    if (g.entries.length > LIMITS.groupEntries) g.entries = g.entries.slice(g.entries.length - LIMITS.groupEntries);
    const count = cr.type === 'event_count' ? g.entries.reduce((a, x) => a + x.weight, 0) : new Set(g.entries.map((x) => x.value)).size;
    if (count < cr.gte!) return null;
    g.entries = [];
    g.cooldown = t + span;
    return { rule: c, anchor: e, count, group: key };
  }
}

// ── rule sets and exceptions ─────────────────────────────────────────────────
export interface DetException { id: string; rule: string; field: string; op: 'equals' | 'contains' | 'startswith' | 'endswith'; value: string; expires_at: string }
export interface RuleSetDoc { format: string; version: string; issued_at: string; library_version: string; rules: Rule[]; exceptions: DetException[] }
export interface ParsedRuleSet { doc: RuleSetDoc; compiled: Compiled[]; byRule: Map<string, DetException[]> }

const EXC_OPS = ['equals', 'contains', 'startswith', 'endswith'];
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

export function validateException(x: any, rules: Set<string>): DetException {
  if (!isObj(x)) throw new RuleError('exception must be an object');
  onlyKeys(x, ['id', 'rule', 'field', 'op', 'value', 'expires_at'], 'exception');
  if (typeof x.id !== 'string' || !EXC_ID_RE.test(x.id)) throw new RuleError(`exception id ${JSON.stringify(x.id)} is invalid`);
  if (!rules.has(x.rule)) throw new RuleError(`exception ${x.id} names rule ${JSON.stringify(x.rule)}, which is not in the set`);
  if (FIELDS[x.field] !== 'text') throw new RuleError(`exception ${x.id}: field ${JSON.stringify(x.field)} must be a text field of the catalogue`);
  if (!EXC_OPS.includes(x.op)) throw new RuleError(`exception ${x.id}: op must be equals, contains, startswith or endswith`);
  if (typeof x.value !== 'string' || x.value === '' || bytes(x.value) > LIMITS.valueLen) throw new RuleError(`exception ${x.id}: value must be 1-${LIMITS.valueLen} characters`);
  if (typeof x.expires_at !== 'string' || !RFC3339.test(x.expires_at) || Number.isNaN(Date.parse(x.expires_at))) throw new RuleError(`exception ${x.id}: expires_at is required`);
  return x as DetException;
}

/** Parse and validate a whole rule set (the same checks the agent makes). */
export function parseRuleSet(input: string | Record<string, any>): ParsedRuleSet {
  let doc: any = input;
  if (typeof input === 'string') {
    if (input.length === 0 || bytes(input) > LIMITS.setBytes) throw new RuleError(`rule set must be 1 byte to ${LIMITS.setBytes} bytes`);
    doc = JSON.parse(input);
  }
  if (!isObj(doc)) throw new RuleError('rule set must be an object');
  onlyKeys(doc, ['format', 'version', 'issued_at', 'library_version', 'rules', 'exceptions'], 'rule set');
  if (doc.format !== RULE_SET_FORMAT) throw new RuleError(`rule set format ${JSON.stringify(doc.format)}, want ${RULE_SET_FORMAT}`);
  if (typeof doc.version !== 'string' || !VERSION_RE.test(doc.version) || typeof doc.library_version !== 'string' || !VERSION_RE.test(doc.library_version)) {
    throw new RuleError('rule set version and library_version are required');
  }
  if (typeof doc.issued_at !== 'string' || !RFC3339.test(doc.issued_at)) throw new RuleError('rule set issued_at is required');
  const rules = doc.rules ?? [], exceptions = doc.exceptions ?? [];
  if (!Array.isArray(rules) || !Array.isArray(exceptions)) throw new RuleError('rules and exceptions must be lists');
  if (rules.length > LIMITS.rules || exceptions.length > LIMITS.exceptions) throw new RuleError(`rule set holds more than ${LIMITS.rules} rules or ${LIMITS.exceptions} exceptions`);
  const ids = new Set<string>();
  const compiled: Compiled[] = [];
  for (const r of rules) {
    if (!isObj(r) || (r.lifecycle !== 'shadow' && r.lifecycle !== 'active')) throw new RuleError(`rule set rule ${r?.id}: lifecycle must be shadow or active`);
    const c = compileRule(r);
    if (ids.has(c.rule.id)) throw new RuleError(`rule set repeats rule ${c.rule.id}`);
    ids.add(c.rule.id);
    compiled.push(c);
  }
  const byRule = new Map<string, DetException[]>();
  const excIds = new Set<string>();
  for (const x of exceptions) {
    const v = validateException(x, ids);
    if (excIds.has(v.id)) throw new RuleError(`rule set repeats exception ${v.id}`);
    excIds.add(v.id);
    byRule.set(v.rule, [...(byRule.get(v.rule) ?? []), v]);
  }
  return { doc: doc as RuleSetDoc, compiled, byRule };
}

/** The id of the first unexpired exception that matches the event, or null. */
export function matchException(list: DetException[] | undefined, e: EngineEvent, now: Date): string | null {
  for (const x of list ?? []) {
    if (!(now.getTime() < Date.parse(x.expires_at))) continue;
    const v = fieldValue(e, x.field);
    if (!v.ok) continue;
    const t = asciiLower(v.text), want = asciiLower(x.value);
    const ok = x.op === 'equals' ? t === want : x.op === 'contains' ? t.includes(want) : x.op === 'startswith' ? t.startsWith(want) : t.endsWith(want);
    if (ok) return x.id;
  }
  return null;
}

// ── risk score (EDR-02.3) ────────────────────────────────────────────────────
export const SEVERITY_WEIGHT: Record<string, number> = { critical: 1.0, high: 0.8, medium: 0.55, low: 0.3 };
export const CRITICALITY_FACTOR: Record<string, number> = { high: 1.25, medium: 1.0, low: 0.75 };
export function riskScore(severity: string, confidence: number, criticality: string): number {
  const s = SEVERITY_WEIGHT[severity] ?? 0.3, f = CRITICALITY_FACTOR[criticality] ?? 1.0;
  return Math.max(0, Math.min(100, Math.round(100 * s * confidence * f)));
}

// ── test cases (DETECTION-CONTENT.md 2.4) ────────────────────────────────────
export interface TestCase { name: string; also_fires?: string[]; events: Record<string, any>[] }
export interface TestFile { rule: string; fire: TestCase[]; benign: TestCase[] }
export const TEST_BASE = Date.UTC(2026, 11, 1, 10, 0, 0);

export function caseEvents(c: TestCase): EngineEvent[] {
  return c.events.map((raw, i) => {
    const { offset_s: off = 0, ...rest } = raw;
    if (typeof off !== 'number' || off < 0 || off > 3600) throw new RuleError(`case "${c.name}" event ${i}: offset_s must be 0-3600`);
    return { ...rest, event_key: rest.event_key ?? `test-${String(i).padStart(3, '0')}`, occurred_at: new Date(TEST_BASE + off * 1000) } as EngineEvent;
  });
}

export function runCase(platform: string, rules: Compiled[], c: TestCase): Map<string, number> {
  const eng = new Engine(platform, rules);
  const fired = new Map<string, number>();
  for (const e of caseEvents(c)) for (const h of eng.evaluate(e)) fired.set(h.rule.rule.id, (fired.get(h.rule.rule.id) ?? 0) + 1);
  return fired;
}

export function checkTestFile(rule: Compiled, all: Compiled[], t: TestFile): string[] {
  const fails: string[] = [];
  const id = rule.rule.id, platform = rule.rule.platforms[0];
  const check = (kind: string, c: TestCase, want: number) => {
    const got = runCase(platform, [rule], c).get(id) ?? 0;
    if (got !== want) fails.push(`${id} ${kind} "${c.name}": fired ${got} times, want ${want}`);
    const lib = runCase(platform, all, c);
    const others = [...lib.entries()].filter(([r, n]) => r !== id && n > 0 && !(c.also_fires ?? []).includes(r)).map(([r]) => r).sort();
    if (others.length) fails.push(`${id} ${kind} "${c.name}": also fires ${others.join(', ')} (misfire, or list them in also_fires)`);
    for (const r of c.also_fires ?? []) if (!lib.get(r)) fails.push(`${id} ${kind} "${c.name}": also_fires lists ${r}, which does not fire`);
  };
  t.fire.forEach((c) => check('fire', c, 1));
  t.benign.forEach((c) => check('benign', c, 0));
  return fails;
}

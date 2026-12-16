/**
 * Endpoint DLP detectors (decision 15), the server's mirror of the agent's
 * agent/securityiq-agent/internal/modules/dlp/detectors.go. Used to validate
 * detectors before they are signed into the `dlp` section and by
 * POST integrations/dlp/test. The same golden sample is pinned in both test
 * suites (dlp_test.go TestBuiltinsGolden, dlp-detectors.spec.ts).
 *
 * Expressions: the agent compiles them with Go's RE2 (linear time). The
 * server accepts only the subset both engines read the same way (no `(?`
 * group other than `(?:`, no backreferences, repetition counts <= 1000)
 * and runs a user expression only inside a vm context with a time limit,
 * because JavaScript's engine backtracks.
 */
import { runInNewContext } from 'node:vm';

export const BUILTINS = ['card_number', 'aadhaar', 'pan_india', 'iban', 'email', 'secret_key'] as const;
export type Builtin = (typeof BUILTINS)[number];
export const BUILTIN_LABELS: Record<Builtin, string> = {
  card_number: 'Payment card number (Luhn checked)',
  aadhaar: 'Aadhaar number (Verhoeff checked)',
  pan_india: 'Indian PAN',
  iban: 'IBAN (mod-97 checked)',
  email: 'Email address',
  secret_key: 'Secret keys and tokens (cloud access keys, private-key headers)',
};

export const MAX_DETECTORS = 64;
export const MAX_KEYWORDS = 256;
export const MAX_KEYWORD_LEN = 128;
export const MAX_PATTERN_LEN = 512;
export const MAX_MATCHES_COUNTED = 10000;
export const MAX_TEST_BYTES = 64 * 1024;
const TEST_TIME_LIMIT_MS = 250;

export const DETECTOR_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;

export class DlpInputError extends Error {}
const fail = (m: string): never => { throw new DlpInputError(m); };

export interface DetectorInput {
  id: string; name: string; kind: 'builtin' | 'keywords' | 'regex'; builtin?: string; keywords?: string[]; pattern?: string;
  case_sensitive: boolean; min_matches: number; severity: (typeof SEVERITIES)[number];
}

const RE_CARD = /\b(?:\d[ -]?){12,18}\d\b/g;
const RE_AADHAAR = /\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b/g;
const RE_PAN = /\b[A-Z]{3}[PCHABGJLFT][A-Z]\d{4}[A-Z]\b/g;
const RE_IBAN = /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b/g;
const RE_EMAIL = /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}\b/g;
const RE_SECRET = new RegExp('AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|'
  + '\\bgh[pousr]_[A-Za-z0-9]{36}\\b|\\bxox[baprs]-[A-Za-z0-9-]{10,72}\\b|\\bsk_live_[A-Za-z0-9]{24,99}\\b|\\bAIza[0-9A-Za-z_-]{35}\\b', 'g');

export function luhn(ds: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = ds.length - 1; i >= 0; i--) {
    let d = ds.charCodeAt(i) - 48;
    if (double) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

const VD = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1], [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]];
const VP = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1], [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]];

export function verhoeff(ds: string): boolean {
  let c = 0;
  for (let i = 0; i < ds.length; i++) c = VD[c][VP[i % 8][ds.charCodeAt(ds.length - 1 - i) - 48]];
  return c === 0;
}

const IBAN_LENGTHS: Record<string, number> = {
  AD: 24, AE: 23, AT: 20, BE: 16, BG: 22, BH: 22, CH: 21, CY: 28, CZ: 24, DE: 22, DK: 18, EE: 20, ES: 24, FI: 18, FR: 27, GB: 22,
  GR: 27, HR: 21, HU: 28, IE: 22, IS: 26, IT: 27, KW: 30, LI: 21, LT: 20, LU: 20, LV: 21, MC: 27, MT: 31, NL: 18, NO: 15, PL: 28,
  PT: 25, QA: 29, RO: 24, SA: 24, SE: 24, SI: 19, SK: 24, TR: 26,
};

export function ibanValid(raw: string): boolean {
  const s = raw.replace(/ /g, '');
  if (s.length < 15 || s.length > 34) return false;
  const want = IBAN_LENGTHS[s.slice(0, 2)];
  if (want !== undefined && want !== s.length) return false;
  let rem = 0;
  for (const ch of s.slice(4) + s.slice(0, 4)) {
    const v = ch >= '0' && ch <= '9' ? ch : ch >= 'A' && ch <= 'Z' ? String(ch.charCodeAt(0) - 55) : null;
    if (v === null) return false;
    for (const d of v) rem = (rem * 10 + (d.charCodeAt(0) - 48)) % 97;
  }
  return rem === 1;
}

const digits = (m: string) => m.replace(/\D/g, '').slice(0, 32);

interface Span { start: number; end: number }

function spans(re: RegExp, text: string, ok?: (m: string) => boolean): Span[] {
  const out: Span[] = [];
  re.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) && out.length < MAX_MATCHES_COUNTED) {
    if (m[0] === '') { re.lastIndex++; continue; }
    if (!ok || ok(m[0])) out.push({ start: m.index, end: m.index + m[0].length });
  }
  return out;
}

export function builtinSpans(b: Builtin, text: string): Span[] {
  switch (b) {
    case 'card_number': return spans(RE_CARD, text, (m) => { const d = digits(m); return d.length >= 13 && d.length <= 19 && d[0] >= '2' && d[0] <= '6' && luhn(d); });
    case 'aadhaar': return spans(RE_AADHAAR, text, (m) => { const d = digits(m); return d.length === 12 && verhoeff(d); });
    case 'pan_india': return spans(RE_PAN, text);
    case 'iban': return spans(RE_IBAN, text, ibanValid);
    case 'email': return spans(RE_EMAIL, text);
    case 'secret_key': return spans(RE_SECRET, text);
  }
  return [];
}

/**
 * The expression subset both RE2 (agent) and JavaScript (this test) read the
 * same way. Returns a reason or null.
 */
export function checkPattern(p: unknown): string | null {
  if (typeof p !== 'string' || p.length === 0 || p.length > MAX_PATTERN_LEN) return `pattern must be 1-${MAX_PATTERN_LEN} characters`;
  if (/\(\?(?!:)/.test(p)) return 'pattern: only (?: ) groups are allowed (no lookaround, named groups or inline flags; use case_sensitive)';
  if (/\\[1-9k]/.test(p)) return 'pattern: backreferences are not supported (RE2)';
  for (const m of p.matchAll(/\{(\d+)(?:,(\d*))?\}/g)) {
    if (Number(m[1]) > 1000 || (m[2] && Number(m[2]) > 1000)) return 'pattern: repetition counts are limited to 1000';
  }
  // Nested unbounded repetition is legal RE2 but compiles very large there
  // and backtracks here: refused so the test and the agent agree.
  if (/\([^()]*[+*][^()]*\)[+*{]/.test(p)) return 'pattern: nested repetition such as (a+)+ is not allowed';
  try { new RegExp(p); } catch (e) { return `pattern: ${(e as Error).message}`; }
  return null;
}

function strList(v: unknown, what: string, max: number, maxLen: number): string[] {
  if (!Array.isArray(v) || v.length === 0 || v.length > max) fail(`${what}: 1-${max} entries`);
  return (v as unknown[]).map((x) => {
    if (typeof x !== 'string' || !x.trim() || x.trim().length > maxLen) fail(`${what}: entries of 1-${maxLen} characters`);
    return (x as string).trim();
  });
}

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);

/** Validate a detector exactly as the agent's compileDetector does. */
export function parseDetector(body: unknown): DetectorInput {
  if (!isObj(body)) fail('detector must be an object');
  const b = body as Record<string, any>;
  const id = b.id ?? b.detector_key;
  if (typeof id !== 'string' || !DETECTOR_ID_RE.test(id)) fail('id must match [a-z0-9][a-z0-9._-]{0,63}');
  const name = typeof b.name === 'string' ? b.name.trim() : '';
  if (name.length > 128) fail('name: at most 128 characters');
  const min = b.min_matches === undefined ? 1 : Number(b.min_matches);
  if (!Number.isInteger(min) || min < 1 || min > 1000) fail('min_matches must be 1-1000');
  const severity = b.severity === undefined ? 'medium' : b.severity;
  if (!SEVERITIES.includes(severity)) fail('severity must be low, medium, high or critical');
  const cs = b.case_sensitive === true;
  const base = { id, name, case_sensitive: cs, min_matches: min, severity };
  switch (b.kind) {
    case 'builtin':
      if (!BUILTINS.includes(b.builtin)) fail(`builtin must be one of ${BUILTINS.join(', ')}`);
      if (b.keywords !== undefined || b.pattern !== undefined) fail('a builtin takes no keywords or pattern');
      return { ...base, kind: 'builtin', builtin: b.builtin };
    case 'keywords':
      if (b.builtin !== undefined || b.pattern !== undefined) fail('keywords takes only keywords');
      return { ...base, kind: 'keywords', keywords: strList(b.keywords, 'keywords', MAX_KEYWORDS, MAX_KEYWORD_LEN) };
    case 'regex': {
      if (b.builtin !== undefined || b.keywords !== undefined) fail('regex takes only pattern');
      const why = checkPattern(b.pattern);
      if (why) fail(why);
      return { ...base, kind: 'regex', pattern: b.pattern };
    }
    default:
      return fail('kind must be builtin, keywords or regex');
  }
}

/** The detector as it goes into the agent's `dlp` section (no undefined keys). */
export function sectionDetector(d: DetectorInput): Record<string, unknown> {
  const out: Record<string, unknown> = { id: d.id, kind: d.kind, min_matches: d.min_matches, severity: d.severity };
  if (d.name) out.name = d.name;
  if (d.case_sensitive) out.case_sensitive = true;
  if (d.kind === 'builtin') out.builtin = d.builtin;
  if (d.kind === 'keywords') out.keywords = d.keywords;
  if (d.kind === 'regex') out.pattern = d.pattern;
  return out;
}

export interface DetectorResult {
  id: string; kind: string; matches: number; reported: boolean; min_matches: number; severity: string;
  /** Offsets in the SAMPLE only (the agent never reports positions or values). */
  spans: Span[];
}

function keywordSpans(d: DetectorInput, text: string): Span[] {
  const hay = d.case_sensitive ? text : text.toLowerCase();
  const out: Span[] = [];
  for (const k0 of d.keywords ?? []) {
    const k = d.case_sensitive ? k0 : k0.toLowerCase();
    let i = hay.indexOf(k);
    while (i >= 0 && out.length < MAX_MATCHES_COUNTED) {
      out.push({ start: i, end: i + k.length });
      i = hay.indexOf(k, i + k.length);
    }
  }
  return out.sort((a, b) => a.start - b.start);
}

function regexSpans(d: DetectorInput, text: string): Span[] {
  const flags = d.case_sensitive ? 'g' : 'gi';
  try {
    return runInNewContext(`(() => {
      const re = new RegExp(pattern, flags); const out = []; let m;
      while ((m = re.exec(text)) && out.length < max) { if (m[0] === '') { re.lastIndex++; continue; } out.push({ start: m.index, end: m.index + m[0].length }); }
      return JSON.stringify(out);
    })()`, { pattern: d.pattern, flags, text, max: MAX_MATCHES_COUNTED }, { timeout: TEST_TIME_LIMIT_MS }) as unknown as Span[];
  } catch (e) {
    if ((e as any)?.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') {
      fail(`detector ${d.id}: the expression took over ${TEST_TIME_LIMIT_MS} ms on this sample here; simplify it`);
    }
    throw e;
  }
}

/** Run detectors on a sample, as the agent would on a file's text. */
export function runDetectors(ds: DetectorInput[], text: string) {
  if (typeof text !== 'string') fail('text must be a string');
  if (Buffer.byteLength(text, 'utf8') > MAX_TEST_BYTES) fail(`text: at most ${MAX_TEST_BYTES} bytes`);
  const results: DetectorResult[] = ds.map((d) => {
    let sp: Span[];
    if (d.kind === 'builtin') sp = builtinSpans(d.builtin as Builtin, text);
    else if (d.kind === 'keywords') sp = keywordSpans(d, text);
    else { const raw = regexSpans(d, text); sp = typeof raw === 'string' ? JSON.parse(raw) : raw; }
    return { id: d.id, kind: d.kind, matches: sp.length, reported: sp.length >= d.min_matches, min_matches: d.min_matches,
      severity: d.severity, spans: sp.slice(0, 100) };
  });
  const rank: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4 };
  const reported = results.filter((r) => r.reported);
  const severity = reported.reduce<string | null>((s, r) => (!s || rank[r.severity] > rank[s] ? r.severity : s), null);
  return { results, would_report: reported.length > 0, total_matches: reported.reduce((n, r) => n + r.matches, 0), severity };
}

import { existsSync, readFileSync } from 'fs';
import { dirname, join } from 'path';
import { BUILTINS, DlpInputError, builtinSpans, checkPattern, ibanValid, luhn, parseDetector, runDetectors, sectionDetector, verhoeff } from './dlp-detectors';

/** The same sample as agent/securityiq-agent/internal/modules/dlp/dlp_test.go (Golden). */
const GOLDEN = 'Card 4111 1111 1111 1111 and 5500-0000-0000-0004; not 4111 1111 1111 1112. '
  + 'Aadhaar 2345 6789 0124, not 2345 6789 0125. PAN ABCPE1234F. IBAN GB82 WEST 1234 5698 7654 32. '
  + 'Mail priya.k@example.co.in. Key AKIAIOSFODNN7EXAMPLE.';
const GOLDEN_COUNTS: Record<string, number> = { card_number: 2, aadhaar: 1, pan_india: 1, iban: 1, email: 1, secret_key: 1 };

function goSource(rel: string): string | null {
  let dir = __dirname;
  for (let i = 0; i < 10; i++) {
    const p = join(dir, rel);
    if (existsSync(p)) return readFileSync(p, 'utf8');
    dir = dirname(dir);
  }
  return null;
}

describe('DLP built-in classifiers mirror the agent', () => {
  it('count the golden sample exactly as dlp_test.go does', () => {
    for (const b of BUILTINS) expect([b, builtinSpans(b, GOLDEN).length]).toEqual([b, GOLDEN_COUNTS[b]]);
  });
  const go = goSource('agent/securityiq-agent/internal/modules/dlp/dlp_test.go');
  (go ? it : it.skip)('the Go test pins the same sample and counts', () => {
    const src = go as string;
    const m = /const Golden = ((?:"[^"]*"\s*\+?\s*)+)/.exec(src);
    const goGolden = [...(m?.[1] ?? '').matchAll(/"([^"]*)"/g)].map((x) => x[1]).join('');
    expect(goGolden).toBe(GOLDEN);
    expect(src).toContain('var goldenCounts = map[string]int{"card_number": 2, "aadhaar": 1, "pan_india": 1, "iban": 1, "email": 1, "secret_key": 1}');
  });
  it('checksums', () => {
    expect(luhn('4111111111111111')).toBe(true);
    expect(luhn('4111111111111112')).toBe(false);
    expect(verhoeff('234567890124')).toBe(true);
    expect(verhoeff('234567890125')).toBe(false);
    expect(ibanValid('GB82 WEST 1234 5698 7654 32')).toBe(true);
    expect(ibanValid('GB82 WEST 1234 5698 7654 33')).toBe(false);
    expect(ibanValid('DE89370400440532013000')).toBe(true);
  });
  it('have no false positives on ordinary numbers', () => {
    const r = runDetectors(BUILTINS.map((b) => parseDetector({ id: b, kind: 'builtin', builtin: b })), 'order 1234567890123 shipped; call 98450 12345');
    expect(r.would_report).toBe(false);
  });
});

describe('detector validation', () => {
  it.each([
    ['backreference', { id: 'a', kind: 'regex', pattern: '(a)\\1' }],
    ['lookahead', { id: 'a', kind: 'regex', pattern: 'a(?=b)' }],
    ['named group', { id: 'a', kind: 'regex', pattern: '(?P<x>a)' }],
    ['inline flag', { id: 'a', kind: 'regex', pattern: '(?i)a' }],
    ['huge count', { id: 'a', kind: 'regex', pattern: 'a{2000}' }],
    ['nested repetition', { id: 'a', kind: 'regex', pattern: '(a+)+$' }],
    ['too long', { id: 'a', kind: 'regex', pattern: 'a'.repeat(513) }],
    ['unknown builtin', { id: 'a', kind: 'builtin', builtin: 'passport' }],
    ['script kind', { id: 'a', kind: 'script', pattern: 'rm -rf /' }],
    ['mixed', { id: 'a', kind: 'builtin', builtin: 'email', pattern: 'x' }],
    ['no keywords', { id: 'a', kind: 'keywords', keywords: [] }],
    ['bad id', { id: 'A B', kind: 'builtin', builtin: 'email' }],
    ['min', { id: 'a', kind: 'builtin', builtin: 'email', min_matches: 0 }],
  ])('refuses %s', (_n, d) => {
    expect(() => parseDetector(d)).toThrow(DlpInputError);
  });
  it('accepts the RE2/JS common subset', () => {
    expect(checkPattern('EMP-\\d{6}')).toBeNull();
    expect(checkPattern('(?:proj|project)[ -]falcon')).toBeNull();
  });
  it('writes the agent section shape', () => {
    expect(sectionDetector(parseDetector({ id: 'kw', kind: 'keywords', keywords: [' Falcon '], min_matches: 2 })))
      .toEqual({ id: 'kw', kind: 'keywords', keywords: ['Falcon'], min_matches: 2, severity: 'medium' });
  });
});

describe('runDetectors (POST dlp/test)', () => {
  it('counts keywords and expressions with thresholds, offsets in the sample only', () => {
    const ds = [
      parseDetector({ id: 'project', kind: 'keywords', keywords: ['Project Falcon', 'CONFIDENTIAL'], min_matches: 2, severity: 'high' }),
      parseDetector({ id: 'emp', kind: 'regex', pattern: 'EMP-\\d{6}' }),
    ];
    const r = runDetectors(ds, 'confidential: project falcon roadmap; emp-123456, EMP-654321');
    expect(r.results.map((x) => [x.id, x.matches, x.reported])).toEqual([['project', 2, true], ['emp', 2, true]]);
    expect(r.severity).toBe('high');
    expect(r.results[1].spans[0]).toEqual({ start: 38, end: 48 });
  });
  it('refuses samples over 64 KiB', () => {
    expect(() => runDetectors([], 'x'.repeat(64 * 1024 + 1))).toThrow(DlpInputError);
  });
});

import * as fs from 'fs';
import * as path from 'path';
import {
  checkPortableRegex, checkTestFile, Compiled, Engine, fieldValue, matchException, parseRule, parseRuleSet, riskScore, RULE_SET_FORMAT,
} from './engine';
import { libraryDir, loadLibrary } from './library';

/**
 * The server half of the CI gate in DETECTION-CONTENT.md 2.4. The agent's
 * Go tests (internal/detrules) run the same library and vectors; both must
 * pass, so the two evaluators cannot disagree on any test case.
 */
describe('detection library on the server evaluator', () => {
  const lib = loadLibrary();
  const all = [...lib.rules.values()];

  it('holds at least 60 Windows rules, each with ATT&CK, severity, confidence and a test case', () => {
    expect(all.filter((r) => r.compiled.rule.platforms.includes('windows')).length).toBeGreaterThanOrEqual(60);
    for (const r of all) {
      expect(r.compiled.rule.attack.technique).toMatch(/^T\d{4}/);
      expect(r.test.fire.length).toBeGreaterThan(0);
      expect(r.test.benign.length).toBeGreaterThan(0);
    }
  });

  it('fires every fire case exactly once, no benign case, and no other rule unless listed', () => {
    const byPlatform = new Map<string, Compiled[]>();
    for (const r of [...all].sort((a, b) => a.id.localeCompare(b.id))) {
      for (const p of r.compiled.rule.platforms) byPlatform.set(p, [...(byPlatform.get(p) ?? []), r.compiled]);
    }
    const fails = all.flatMap((r) => checkTestFile(r.compiled, byPlatform.get(r.compiled.rule.platforms[0])!, r.test));
    expect(fails).toEqual([]);
  });

  it('refuses a library whose manifest is stale', () => {
    const tmp = fs.mkdtempSync(path.join(require('os').tmpdir(), 'siq-lib-'));
    fs.cpSync(libraryDir(), tmp, { recursive: true });
    const f = path.join(tmp, 'rules', 'windows', 'SIQ-WIN-EXEC-001.json');
    fs.writeFileSync(f, fs.readFileSync(f, 'utf8').replace('"high"', '"low"'));
    expect(() => loadLibrary(tmp)).toThrow(/stale/);
    fs.rmSync(tmp, { recursive: true, force: true });
  });
});

describe('shared conformance vectors', () => {
  const v = JSON.parse(fs.readFileSync(path.join(libraryDir(), 'conformance', 'validator.json'), 'utf8'));

  it.each(v.regex.map((r: any) => [r.pattern.slice(0, 40), r.pattern, r.ok]))('regex %s', (_n, pattern, ok) => {
    let accepted = true;
    try { checkPortableRegex(pattern as string); } catch { accepted = false; }
    expect(accepted).toBe(ok);
  });

  it.each(v.rules.map((r: any) => [r.name, r.rule, r.ok]))('rule: %s', (_n, rule, ok) => {
    let accepted = true;
    try { parseRule(rule); } catch { accepted = false; }
    expect(accepted).toBe(ok);
  });

  it.each(v.fields.map((f: any, i: number) => [i, f]))('field vector %d', (_i, f: any) => {
    const got = fieldValue({ ...f.event, occurred_at: new Date() }, f.field);
    if (f.value === null) expect(got.ok).toBe(false);
    else if (typeof f.value === 'number') expect([got.ok, got.isNum, got.num]).toEqual([true, true, f.value]);
    else expect([got.ok, got.text]).toEqual([true, f.value]);
  });
});

describe('rule sets, exceptions, correlation and risk', () => {
  const lib = loadLibrary();
  const ruleOf = (id: string, lifecycle = 'active') => ({ ...lib.rules.get(id)!.compiled.rule, lifecycle });
  const doc = (rules: any[], exceptions: any[] = []) => ({ format: RULE_SET_FORMAT, version: 'dr-1', issued_at: '2026-12-24T00:00:00Z', library_version: '1.0.0', rules, exceptions });

  it('accepts the whole library as a rule set and refuses bad sets (fail closed)', () => {
    expect(parseRuleSet(doc([...lib.rules.keys()].map((id) => ruleOf(id)))).compiled.length).toBe(lib.rules.size);
    const r = ruleOf('SIQ-WIN-EXEC-001');
    const exc = { id: 'x1', rule: r.id, field: 'process.parent_name', op: 'equals', value: 'explorer.exe', expires_at: '2099-01-01T00:00:00Z' };
    for (const bad of [
      doc([{ ...r, lifecycle: 'draft' }]), doc([r, r]), doc([r], [{ ...exc, field: 'process.pid' }]), doc([r], [{ ...exc, rule: 'SIQ-WIN-EXEC-002' }]),
      doc([r], [{ ...exc, expires_at: undefined }]), { ...doc([r]), format: 'x' }, { ...doc([r]), run: 'cmd' },
    ]) expect(() => parseRuleSet(bad as any)).toThrow();
    const set = parseRuleSet(doc([r], [exc]));
    const e = { event_type: 'process_start', occurred_at: new Date(), process: { process_name: 'powershell.exe', parent_name: 'Explorer.exe' } };
    expect(matchException(set.byRule.get(r.id), e, new Date())).toBe('x1');
    expect(matchException(set.byRule.get(r.id), e, new Date('2100-01-01'))).toBeNull();
  });

  it('brute-force correlation counts de-duplicated failures by repeat_count', () => {
    const eng = new Engine('windows', [lib.rules.get('SIQ-WIN-CRED-010')!.compiled]);
    const fail = (s: number, repeat?: number) => ({ event_type: 'logon', occurred_at: new Date(Date.UTC(2026, 0, 1) + s * 1000), user_name: 'a',
      network: { source_ip: '203.0.113.5' }, raw_event: { outcome: 'failure', ...(repeat ? { repeat_count: repeat } : {}) } });
    expect(eng.evaluate(fail(0))).toHaveLength(0);
    const hits = eng.evaluate(fail(61, 20));
    expect(hits).toHaveLength(1);
    expect(hits[0].count).toBe(22);
    expect(eng.evaluate(fail(62, 20))).toHaveLength(0); // cooldown
  });

  it('scores risk from severity, confidence and asset criticality', () => {
    expect(riskScore('critical', 0.9, 'high')).toBe(100);
    expect(riskScore('high', 0.8, 'medium')).toBe(64);
    expect(riskScore('high', 0.8, 'low')).toBe(48);
    expect(riskScore('low', 0.4, 'medium')).toBe(12);
  });
});

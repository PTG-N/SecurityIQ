import { existsSync, readFileSync } from 'fs';
import { dirname, join } from 'path';
import { HIGH_IMPACT_REMEDIATIONS, formatConfigItems, parseConfigItems, validateAgentParams } from '../wire/catalogue';
import {
  CONFIG_CATALOGUE, ConfigInputError, REDISPATCH_MS, assignmentApproval, baselineDigest, compliancePercent, itemStatus, itemsFor,
  parseBaselineInput, planDevice, validateItem,
} from './config-wire';

function contracts(): string | null {
  let dir = __dirname;
  for (let i = 0; i < 10; i++) {
    const p = join(dir, 'docs/agent/CONTRACTS.md');
    if (existsSync(p)) return readFileSync(p, 'utf8');
    dir = dirname(dir);
  }
  return null;
}

describe('remediation catalogue mirror', () => {
  const doc = contracts();
  (doc ? it : it.skip)('equals the catalogue table of CONTRACTS.md (which the agent checks against catalogue.go)', () => {
    const rows = [...(doc as string).matchAll(/^\| `([a-z0-9._]+)` \| (EP-[A-Z0-9-]+) \| (windows|linux|darwin) \| (\*\*high\*\*|low) \| ([^|]+) \|/gm)];
    const fromDoc = rows.map((m) => {
      const params = [...m[5].matchAll(/`([a-z_]+)` (\d+)(?: or \d+)?–(\d+) \((\d+)\)/g)].map((p) => ({ name: p[1], max: Number(p[3]), default: Number(p[4]) }));
      return { id: m[1], check_id: m[2], platform: m[3], impact: m[4] === 'low' ? 'low' : 'high', params };
    }).sort((a, b) => a.id.localeCompare(b.id));
    const ours = CONFIG_CATALOGUE.map((r) => ({ id: r.id, check_id: r.check_id, platform: r.platform, impact: r.impact,
      params: r.params.map((p) => ({ name: p.name, max: p.max, default: p.default })) })).sort((a, b) => a.id.localeCompare(b.id));
    expect(fromDoc.length).toBe(30);
    expect(ours).toEqual(fromDoc);
  });

  it('marks exactly HIGH_IMPACT_REMEDIATIONS as high impact', () => {
    expect(CONFIG_CATALOGUE.filter((r) => r.impact === 'high').map((r) => r.id).sort()).toEqual([...HIGH_IMPACT_REMEDIATIONS].sort());
  });
});

describe('baseline input', () => {
  const ok = { baseline_key: 'corp-workstations', name: 'Corp', items: [
    { id: 'linux.sysctl.send_redirects', mode: 'enforce_continuous' },
    { id: 'win.screen_lock.timeout', mode: 'enforce_once', params: { seconds: 300 } },
    { id: 'win.account_policy.lockout', mode: 'audit' },
    { id: 'win.bitlocker.status', mode: 'audit' },
  ] };

  it('applies defaults and bounds like the agent', () => {
    const b = parseBaselineInput(ok);
    expect(b.items.find((i) => i.id === 'win.account_policy.lockout')?.params).toEqual({ threshold: 10, duration_minutes: 15, window_minutes: 15 });
    expect(b.items.find((i) => i.id === 'win.screen_lock.timeout')?.params).toEqual({ seconds: 300 });
  });

  it.each([
    [{ id: 'win.screen_lock.timeout', mode: 'enforce_once', params: { seconds: 30 } }, /60-900/],
    [{ id: 'win.screen_lock.timeout', mode: 'enforce_once', params: { path: 'C:\\x' } }, /undeclared/],
    [{ id: 'win.bitlocker.status', mode: 'enforce_once' }, /report-only/],
    [{ id: 'win.account_policy.lockout', mode: 'audit', params: { duration_minutes: 15, window_minutes: 30 } }, /window_minutes/],
    [{ id: 'win.account_policy.password', mode: 'audit', params: { max_age_days: 7 } }, /max_age_days/],
    [{ id: 'reg.add', mode: 'audit' }, /unknown remediation/],
    [{ id: 'linux.auditd.enabled', mode: 'run' }, /mode/],
    [{ id: 'win.screen_lock.timeout', mode: 'enforce_once', params: { seconds: 300.5 } }, /integer/],
  ])('refuses %j', (item, re) => {
    expect(() => validateItem(item)).toThrow(re as RegExp);
  });

  it('refuses bad keys and duplicates', () => {
    expect(() => parseBaselineInput({ ...ok, baseline_key: 'Bad Key' })).toThrow(ConfigInputError);
    expect(() => parseBaselineInput({ ...ok, items: [ok.items[0], ok.items[0]] })).toThrow(/twice/);
    expect(() => parseBaselineInput({ ...ok, items: [] })).toThrow(/non-empty/);
  });

  it('produces per-platform items the agent Verifier accepts, and a stable digest', () => {
    const b = parseBaselineInput(ok);
    const win = formatConfigItems(itemsFor(b.items, 'windows'));
    expect(win).toBe('win.account_policy.lockout=audit,duration_minutes:15,threshold:10,window_minutes:15;win.bitlocker.status=audit;win.screen_lock.timeout=enforce_once,seconds:300');
    expect(validateAgentParams('APPLY_CONFIG_BASELINE', { items: win })).toEqual([]);
    expect(parseConfigItems(formatConfigItems(itemsFor(b.items, 'linux')))).toEqual([{ id: 'linux.sysctl.send_redirects', mode: 'enforce_continuous', params: {} }]);
    expect(itemsFor(b.items, 'darwin')).toEqual([]);
    const reordered = parseBaselineInput({ ...ok, items: [...ok.items].reverse() });
    expect(baselineDigest(reordered.items)).toBe(baselineDigest(b.items));
    expect(baselineDigest(parseBaselineInput({ ...ok, items: ok.items.slice(1) }).items)).not.toBe(baselineDigest(b.items));
  });
});

describe('large rollouts', () => {
  it('need approval of the current digest above the threshold', () => {
    expect(assignmentApproval({ device_count: 25, approved_digest: null, digest: 'a', threshold: 25 })).toBe('not_required');
    expect(assignmentApproval({ device_count: 26, approved_digest: null, digest: 'a', threshold: 25 })).toBe('pending_approval');
    expect(assignmentApproval({ device_count: 26, approved_digest: 'a', digest: 'a', threshold: 25 })).toBe('approved');
    expect(assignmentApproval({ device_count: 26, approved_digest: 'old', digest: 'a', threshold: 25 })).toBe('pending_approval');
  });
});

describe('dispatch plan', () => {
  const now = Date.parse('2026-12-15T12:00:00Z');
  const low = [{ id: 'linux.sysctl.send_redirects', mode: 'enforce_continuous' as const, params: {} }];
  const items = formatConfigItems(low);
  const ago = (min: number) => new Date(now - min * 60_000).toISOString();

  it('issues a baseline not yet sent, and nothing while one is open or in force', () => {
    expect(planDevice(low, [], [], now)).toMatchObject({ action: 'issue', items });
    expect(planDevice(low, [{ id: 'c1', items, status: 'delivered', issued_at: ago(1) }], [], now).action).toBe('none');
    expect(planDevice(low, [{ id: 'c1', items, status: 'succeeded', issued_at: ago(60) }], [], now)).toMatchObject({ action: 'none', reason: 'baseline in force' });
    // A different (older) baseline does not count.
    expect(planDevice(low, [{ id: 'c0', items: 'linux.auditd.enabled=audit', status: 'succeeded', issued_at: ago(1) }], [], now).action).toBe('issue');
  });

  it('retries a failed command only after 15 minutes', () => {
    expect(planDevice(low, [{ id: 'c1', items, status: 'failed', issued_at: ago(5) }], [], now).action).toBe('none');
    expect(planDevice(low, [{ id: 'c1', items, status: 'failed', issued_at: ago(16) }], [], now).action).toBe('issue');
  });

  it('re-dispatches when the agent reported a continuous drift it did not re-apply', () => {
    const c = [{ id: 'c1', items, status: 'succeeded', issued_at: ago(20) }];
    expect(planDevice(low, c, [{ occurred_at: ago(1), remediation_id: 'linux.sysctl.send_redirects', mode: 'enforce_continuous', reapplied: false }], now).action).toBe('issue');
    expect(planDevice(low, c, [{ occurred_at: ago(1), remediation_id: 'linux.sysctl.send_redirects', mode: 'enforce_continuous', reapplied: true }], now).action).toBe('none');
    expect(planDevice(low, [{ ...c[0], issued_at: ago(5) }], [{ occurred_at: ago(1), remediation_id: 'linux.sysctl.send_redirects', mode: 'enforce_continuous', reapplied: false }], now).action).toBe('none');
    expect(REDISPATCH_MS).toBe(15 * 60_000);
  });

  it('never issues a baseline with an enforced high-impact item: it needs an approved response action', () => {
    const high = [...low, { id: 'linux.sshd.password_auth', mode: 'enforce_once' as const, params: {} }];
    expect(planDevice(high, [], [], now).action).toBe('needs_approval');
    expect(planDevice([{ id: 'linux.sshd.password_auth', mode: 'audit' as const, params: {} }], [], [], now).action).toBe('issue');
  });
});

describe('compliance', () => {
  const change = (outcome: string, post: string | null, at = '2026-12-15T10:00:00Z') =>
    ({ occurred_at: at, remediation_id: 'x', outcome, post_check: post, reason: null, trigger: 'command' });
  const drift = (reapplied: boolean, outcome: string | null, at = '2026-12-15T11:00:00Z') =>
    ({ occurred_at: at, remediation_id: 'x', mode: 'enforce_continuous', reapplied, outcome, reason: null });

  it('is compliant only when the post-check passed, never on a command alone', () => {
    expect(itemStatus(undefined, undefined)).toBe('pending');
    expect(itemStatus(change('applied', 'pass'), undefined)).toBe('compliant');
    expect(itemStatus(change('applied', 'fail'), undefined)).toBe('failed');
    expect(itemStatus(change('failed', 'fail'), undefined)).toBe('failed');
    expect(itemStatus(change('audit_fail', 'fail'), undefined)).toBe('audit_fail');
    expect(itemStatus(change('applied', 'pass'), drift(false, null))).toBe('drifted');
    expect(itemStatus(change('applied', 'pass'), drift(true, 'applied'))).toBe('compliant');
    expect(itemStatus(change('applied', 'pass', '2026-12-15T12:00:00Z'), drift(false, null))).toBe('compliant');
    expect(itemStatus(change('reverted', 'fail'), undefined)).toBe('pending');
  });

  it('counts applicable items only', () => {
    expect(compliancePercent(['compliant', 'failed', 'not_applicable'])).toBe(50);
    expect(compliancePercent(['not_applicable'])).toBeNull();
  });
});

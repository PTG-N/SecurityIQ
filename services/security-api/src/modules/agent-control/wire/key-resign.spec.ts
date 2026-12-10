import {
  RESIGN_ARTIFACT_RESEND_MS, RESIGN_ARTIFACT_SENDS, RESIGN_MARGIN_SECONDS, RESIGN_POLICY_RESEND_MS, ResignBudget,
  applyResignStatus, heldFromStatus, planResign, resignDueAt, resignFinished, resignMessages,
} from './key-resign';
import type { ReleaseRow } from './artifact-version';

const HS = 'ARTIFACT_KIND_HASH_SET';
const RB = 'ARTIFACT_KIND_RULE_BUNDLE';
const AB = 'ARTIFACT_KIND_AGENT_BINARY';
const t0 = new Date('2026-12-10T12:00:00Z');
const at = (ms: number) => new Date(t0.getTime() + ms);
const sha = (c: string) => c.repeat(64);
const row = (kind: string, version: string, platform: string, s: string, arch = 'any'): ReleaseRow => ({ kind, version, platform, arch, sha256: s, size: 10 });

describe('re-sign after a key switch: what the device holds (SR-22)', () => {
  it('tracks applied (and a staged agent binary) versions; a failure or a lower version never changes it', () => {
    let held = heldFromStatus(null, [
      { kind: HS, version: '2026.12.10.1', state: 'applied', detail: '' },
      { kind: RB, version: '3', state: 'failed' },
      { kind: AB, version: '1.4.0', state: 'downloaded' },
      { kind: 'ARTIFACT_KIND_SOFTWARE_PACKAGE', version: '1', state: 'applied' },
      { kind: HS, version: 'not-numeric', state: 'applied' },
    ], t0);
    expect(Object.keys(held).sort()).toEqual([AB, HS]);
    held = heldFromStatus(held, [{ kind: HS, version: '2026.12.9', state: 'applied' }, { kind: RB, version: '7', state: 'downloaded' }], t0);
    expect(held[HS]!.version).toBe('2026.12.10.1');
    expect(held[RB]).toBeUndefined();
    held = heldFromStatus(held, [{ kind: HS, version: '2026.12.10.2', state: 'applied' }], t0);
    expect(held[HS]!.version).toBe('2026.12.10.2');
  });
});

describe('re-sign after a key switch: spreading the start (SR-22)', () => {
  const grace = at(24 * 3600_000);

  it('spreads 10,000 devices switching in the same minute over the window, never past grace end - margin', () => {
    const perMinute = new Map<number, number>();
    let max = 0;
    for (let i = 0; i < 10_000; i++) {
      const due = resignDueAt('rot-1', `DEV-${i.toString(16).padStart(16, '0')}`, t0, grace, 6 * 3600);
      expect(due.getTime()).toBeGreaterThanOrEqual(t0.getTime());
      expect(due.getTime()).toBeLessThanOrEqual(t0.getTime() + 6 * 3600_000);
      const m = Math.floor((due.getTime() - t0.getTime()) / 60_000);
      perMinute.set(m, (perMinute.get(m) ?? 0) + 1);
      max = Math.max(max, perMinute.get(m)!);
    }
    // Mean 10,000 / 360 ≈ 28 per minute; no minute takes a stampede.
    expect(perMinute.size).toBeGreaterThan(350);
    expect(max).toBeLessThan(70);
  });

  it('is deterministic per device and rotation, and starts at once when the device switches late', () => {
    const a = resignDueAt('rot-1', 'DEV-1', t0, grace, 6 * 3600);
    expect(resignDueAt('rot-1', 'DEV-1', t0, grace, 6 * 3600)).toEqual(a);
    expect(resignDueAt('rot-2', 'DEV-1', t0, grace, 6 * 3600).getTime() === a.getTime()).toBe(false);
    const late = at(24 * 3600_000 - RESIGN_MARGIN_SECONDS * 1000 - 1);
    expect(resignDueAt('rot-1', 'DEV-1', late, grace, 6 * 3600)).toEqual(late);
    expect(resignDueAt('rot-1', 'DEV-1', t0, grace, 0)).toEqual(t0);
  });
});

describe('re-sign after a key switch: plan and deliveries (SR-22)', () => {
  const builds = [
    row(HS, '2026.12.10.1', 'linux', sha('a')), row(HS, '2026.12.10.1', 'windows', sha('b')),
    row(RB, '3', 'any', sha('c')), row(RB, '3', 'linux', sha('d'), 'amd64'),
    row(AB, '1.4.0', 'linux', sha('e')),
  ];
  const held = {
    [HS]: { version: '2026.12.10.1', at: '' }, [RB]: { version: '3', at: '' }, [AB]: { version: '1.4.0', at: '' },
    ARTIFACT_KIND_YARA_SET: { version: '9', at: '' },
  };

  it('plans the policy in force and every held artefact with the SHA-256 of the build the device was announced', () => {
    const plan = planResign({ held, policyVersionApplied: '12', agentVersion: '1.3.0', platform: 'linux', builds, now: t0 });
    expect(plan.policy).toEqual({ version: '12', state: 'pending', sends: 0, sentAt: null });
    expect(plan.artifacts[HS]).toMatchObject({ version: '2026.12.10.1', sha256: sha('a'), state: 'pending' });
    expect(plan.artifacts[RB]).toMatchObject({ version: '3', sha256: sha('c'), state: 'pending' }); // arch-any build, as announced
    expect(plan.artifacts[AB]).toMatchObject({ state: 'pending', sha256: sha('e') });
    expect(plan.artifacts.ARTIFACT_KIND_YARA_SET.state).toBe('unavailable');
    // The agent already runs the staged binary: nothing re-verifies it.
    expect(planResign({ held, policyVersionApplied: null, agentVersion: 'v1.4.0', platform: 'linux', builds, now: t0 }).artifacts[AB].state).toBe('skipped');
    expect(planResign({ held: {}, policyVersionApplied: null, platform: 'linux', builds, now: t0 }).policy.state).toBe('none');
  });

  it('sends the policy twice, 30 minutes apart (the agent never acknowledges a re-signature), then counts it sent', () => {
    let plan = planResign({ held: {}, policyVersionApplied: '12', platform: 'linux', builds, now: t0 });
    let d = resignMessages(plan, t0);
    expect(d.policyVersion).toBe('12');
    plan = d.plan;
    expect(resignFinished(plan)).toBe(false);
    expect(resignMessages(plan, at(RESIGN_POLICY_RESEND_MS - 1)).policyVersion).toBeNull();
    d = resignMessages(plan, at(RESIGN_POLICY_RESEND_MS));
    expect(d.policyVersion).toBe('12');
    expect(d.plan.policy.state).toBe('sent');
    expect(resignFinished(d.plan)).toBe(true);
  });

  it('skips the policy when the normal path sends one, and is superseded by a newer applied version', () => {
    const plan = planResign({ held: {}, policyVersionApplied: '12', platform: 'linux', builds, now: t0 });
    expect(resignMessages(plan, t0, { skipPolicy: true }).policyVersion).toBeNull();
    const d = resignMessages(plan, t0, { policyVersionApplied: '13' });
    expect(d.policyVersion).toBeNull();
    expect(d.plan.policy.state).toBe('superseded');
  });

  it('announces each held artefact at the same version and SHA-256, resends without a status, then gives up as unconfirmed', () => {
    let plan = planResign({ held: { [HS]: held[HS] }, policyVersionApplied: null, platform: 'linux', builds, now: t0 });
    let d = resignMessages(plan, t0, { noticeNotBefore: at(-5) });
    expect(d.notices).toEqual([{ kind: HS, version: '2026.12.10.1', ring: 'broad', sha256: Buffer.from(sha('a'), 'hex').toString('base64'), not_before: at(-5).toISOString() }]);
    plan = d.plan;
    expect(resignMessages(plan, at(1000)).notices).toHaveLength(0);
    expect(resignMessages(plan, at(1000), { skipKinds: [HS] }).notices).toHaveLength(0);
    let t = 0;
    for (let i = 1; i < RESIGN_ARTIFACT_SENDS; i++) {
      t += RESIGN_ARTIFACT_RESEND_MS;
      d = resignMessages(plan, at(t));
      expect(d.notices).toHaveLength(1);
      plan = d.plan;
    }
    expect(plan.artifacts[HS].sends).toBe(RESIGN_ARTIFACT_SENDS);
    d = resignMessages(plan, at(t + RESIGN_ARTIFACT_RESEND_MS));
    expect(d.notices).toHaveLength(0);
    expect(d.plan.artifacts[HS].state).toBe('unconfirmed');
    expect(resignFinished(d.plan)).toBe(true);
  });

  it('confirms from the agent statuses: stored new signature or already current; not "sent no signature"; newer supersedes', () => {
    const plan = resignMessages(planResign({ held, policyVersionApplied: null, agentVersion: '1.0', platform: 'linux', builds, now: t0 }), t0).plan;
    expect(applyResignStatus(plan, [{ kind: 'ARTIFACT_KIND_PATCH_CATALOGUE', version: '1', state: 'applied' }])).toBeNull();
    let p = applyResignStatus(plan, [
      { kind: HS, version: '2026.12.10.1', state: 'applied', detail: 'already installed (the server sent no signature by the current command key)' },
    ])!;
    expect(p.artifacts[HS].state).toBe('pending');
    p = applyResignStatus(p, [
      { kind: HS, version: '2026.12.10.1', state: 'applied', detail: 'already installed; signature by the current command key stored' },
      { kind: RB, version: '4', state: 'applied', detail: '' },
      { kind: AB, version: '1.4.0', state: 'failed', detail: 'download: 503' },
    ])!;
    expect(p.artifacts[HS].state).toBe('done');
    expect(p.artifacts[RB].state).toBe('superseded');
    expect(p.artifacts[AB]).toMatchObject({ state: 'pending', detail: 'failed: download: 503' });
    expect(resignFinished(p)).toBe(false);
    p = applyResignStatus(p, [{ kind: AB, version: '1.4.0', state: 'applied', detail: 'already installed' }])!;
    expect(resignFinished(p)).toBe(true);
  });

  it('caps job starts per tenant per minute', () => {
    const b = new ResignBudget(3);
    expect([1, 2, 3, 4].map(() => b.take('t1', t0))).toEqual([true, true, true, false]);
    expect(b.take('t2', t0)).toBe(true);
    expect(b.take('t1', at(20_000))).toBe(true);
    expect(b.take('t1', at(20_000))).toBe(false);
  });
});

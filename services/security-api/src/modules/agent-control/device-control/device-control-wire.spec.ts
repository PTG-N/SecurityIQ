import { existsSync, readFileSync } from 'fs';
import { dirname, join } from 'path';
import {
  DC_CLASSES, DC_KEYS, checkExceptionExpiry, composeDeviceControl, maxExceptionHours, parsePolicyInput, parseScope,
  reconcileStep, sectionSha256, sectionText, validateDeviceControlPolicy,
} from './device-control-wire';

function repoFile(rel: string): string | null {
  let dir = __dirname;
  for (let i = 0; i < 10; i++) {
    if (existsSync(join(dir, 'proto')) && existsSync(join(dir, 'agent'))) return join(dir, rel);
    dir = dirname(dir);
  }
  return null;
}

describe('devicecontrol section mirrors the agent (config.go)', () => {
  const path = repoFile('agent/securityiq-agent/internal/modules/devicecontrol/config.go');
  const src = path && existsSync(path) ? readFileSync(path, 'utf8') : null;
  (src ? it : it.skip)('has the same top-level keys as the Go Config struct', () => {
    const block = /type Config struct \{([\s\S]*?)\n\}/.exec(src as string)?.[1] ?? '';
    const keys = [...block.matchAll(/json:"([a-z_]+)/g)].map((m) => m[1]);
    expect([...keys].sort()).toEqual([...DC_KEYS].sort());
  });
  (src ? it : it.skip)('knows the same classes as the agent', () => {
    const classes = [...(src as string).matchAll(/Class[A-Za-z]+\s+= "([a-z_]+)"/g)].map((m) => m[1]);
    expect([...classes].sort()).toEqual([...DC_CLASSES].sort());
  });
});

describe('validateDeviceControlPolicy', () => {
  it('accepts valid sections', () => {
    for (const p of [{}, { classes: { mass_storage: 'block', cd_dvd: 'read_only', hid: 'allow' }, allow_list: [{ id: '0951:1666:AA11', note: 'backup' }],
      encrypted_models: [{ id: '0951:1666', name: 'IronKey' }], notify_text: 'Blocked', mode: 'audit', default_action: 'block',
      max_exception_hours: 168, poll_interval_seconds: 5, linux_strict: true, enabled: true }]) {
      expect(validateDeviceControlPolicy(p)).toEqual([]);
    }
  });
  it.each([
    [{ classes: { hid: 'block' } }, /never blocked/],
    [{ classes: { hub: 'read_only' } }, /never blocked/],
    [{ classes: { mtp: 'read_only' } }, /read_only exists only/],
    [{ default_action: 'read_only' }, /default_action read_only/],
    [{ classes: { usb_stick: 'block' } }, /unknown class/],
    [{ blockk: true }, /unknown key/],
    [{ allow_list: [{ id: '0781:55AB' }] }, /allow_list\[0\]\.id/],
    [{ allow_list: [{ id: '0781:5581', serial: 'x' }] }, /unknown key "serial"/],
    [{ encrypted_models: [{ id: '0781:5581:x' }] }, /encrypted_models\[0\]\.id/],
    [{ max_exception_hours: 169 }, /max_exception_hours/],
    [{ notify_text: 'x'.repeat(501) }, /notify_text/],
    ['not an object', /must be an object/],
  ])('refuses %j', (p, re) => {
    expect(validateDeviceControlPolicy(p).join('; ')).toMatch(re);
  });
  it('parsePolicyInput takes JSON text and throws on errors', () => {
    expect(parsePolicyInput('{"classes":{"mass_storage":"block"}}')).toEqual({ classes: { mass_storage: 'block' } });
    expect(() => parsePolicyInput('{')).toThrow(/not valid JSON/);
    expect(() => parsePolicyInput({ classes: { hid: 'block' } })).toThrow(/never blocked/);
    expect(parseScope(undefined)).toBe('');
    expect(parseScope('local-pilot')).toBe('local-pilot');
    expect(() => parseScope('../x')).toThrow();
  });
});

describe('composeDeviceControl', () => {
  const base = { classes: { mass_storage: 'block' as const, mtp: 'block' as const }, allow_list: [{ id: '0781:5581' }], notify_text: 'Blocked',
    max_exception_hours: 8 };
  it('overlays classes, unions lists and replaces scalars', () => {
    const c = composeDeviceControl(base, { classes: { mass_storage: 'read_only' }, allow_list: [{ id: '0781:5581' }, { id: '0951:1666:AA11' }],
      notify_text: 'Engineering: read only' });
    expect(c).toEqual({
      classes: { mass_storage: 'read_only', mtp: 'block' }, allow_list: [{ id: '0781:5581' }, { id: '0951:1666:AA11' }],
      notify_text: 'Engineering: read only', max_exception_hours: 8,
    });
    expect(validateDeviceControlPolicy(c)).toEqual([]);
  });
  it('writes keys in a fixed order, so the hash is stable', () => {
    const a = sectionText(composeDeviceControl({ notify_text: 'x', classes: { mtp: 'block', cd_dvd: 'block' } }, null));
    const b = sectionText(composeDeviceControl({ classes: { cd_dvd: 'block', mtp: 'block' }, notify_text: 'x' }, null));
    expect(a).toBe(b);
    expect(a).toBe('{"classes":{"cd_dvd":"block","mtp":"block"},"notify_text":"x"}');
    expect(sectionSha256(a)).toMatch(/^[0-9a-f]{64}$/);
  });
  it('the hash is SHA-256 of the exact UTF-8 bytes (what the agent hashes)', () => {
    expect(sectionSha256('{}')).toBe('44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a');
    expect(sectionSha256('{"notify_text":"é"}')).not.toBe(sectionSha256('{"notify_text":"e"}'));
  });
});

describe('exception expiry (server check before signing)', () => {
  const now = Date.UTC(2026, 11, 15, 10, 0, 0);
  const at = (h: number) => String(Math.floor(now / 1000) + h * 3600);
  it('allows up to the policy maximum and refuses past or longer ones', () => {
    expect(checkExceptionExpiry(at(2), now, 24)).toBeNull();
    expect(checkExceptionExpiry(at(25), now, 24)).toMatch(/at most 24 hours/);
    expect(checkExceptionExpiry(at(-1), now, 24)).toMatch(/already have expired/);
    expect(checkExceptionExpiry(at(200), now, 168)).toMatch(/at most 168 hours/);
    expect(checkExceptionExpiry('soon', now, 24)).toMatch(/Unix seconds/);
    expect(maxExceptionHours(null)).toBe(24);
    expect(maxExceptionHours({ max_exception_hours: 4 })).toBe(4);
  });
});

describe('reconcileStep (policy reaches enforcement only by command)', () => {
  const now = Date.UTC(2026, 11, 15, 10, 0, 0);
  const sha = 'ab'.repeat(32);
  const cmd = (type: string, status: string, minsAgo: number, s = sha) => ({ type, params: type === 'APPLY_DEVICE_CONTROL' ? { policySha256: s } : {},
    status, issued_at: new Date(now - minsAgo * 60_000) });
  it('applies a new section, once', () => {
    expect(reconcileStep(sha, null, now)).toEqual({ issue: 'APPLY_DEVICE_CONTROL', sha });
    expect(reconcileStep(sha, cmd('APPLY_DEVICE_CONTROL', 'succeeded', 500), now).issue).toBeNull();
    expect(reconcileStep(sha, cmd('APPLY_DEVICE_CONTROL', 'accepted', 1), now).issue).toBeNull();
    expect(reconcileStep(sha, cmd('APPLY_DEVICE_CONTROL', 'succeeded', 1, 'cd'.repeat(32)), now)).toEqual({ issue: 'APPLY_DEVICE_CONTROL', sha });
  });
  it('retries a failed or expired attempt after 30 minutes, not before', () => {
    expect(reconcileStep(sha, cmd('APPLY_DEVICE_CONTROL', 'expired', 5), now).issue).toBeNull();
    expect(reconcileStep(sha, cmd('APPLY_DEVICE_CONTROL', 'failed', 31), now).issue).toBe('APPLY_DEVICE_CONTROL');
  });
  it('removes enforcement when the section is gone; break glass is not undone by the sweep', () => {
    expect(reconcileStep(null, cmd('APPLY_DEVICE_CONTROL', 'succeeded', 10), now)).toEqual({ issue: 'REMOVE_DEVICE_CONTROL' });
    expect(reconcileStep(null, cmd('REMOVE_DEVICE_CONTROL', 'succeeded', 10), now).issue).toBeNull();
    expect(reconcileStep(null, null, now).issue).toBeNull();
    // Break glass stays until a new section is published or the console re-applies.
    expect(reconcileStep(sha, cmd('REMOVE_DEVICE_CONTROL', 'succeeded', 1), now, { lastApplySha: sha }).issue).toBeNull();
    expect(reconcileStep(sha, cmd('REMOVE_DEVICE_CONTROL', 'succeeded', 1), now, { lastApplySha: sha, force: true }).issue).toBe('APPLY_DEVICE_CONTROL');
    expect(reconcileStep(sha, cmd('REMOVE_DEVICE_CONTROL', 'succeeded', 1), now, { lastApplySha: 'cd'.repeat(32) }).issue).toBe('APPLY_DEVICE_CONTROL');
  });
});

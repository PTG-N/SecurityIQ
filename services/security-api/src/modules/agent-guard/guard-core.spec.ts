import { generateKeyPairSync, sign, verify } from 'crypto';
import {
  DEFAULT_RINGS, DEFAULT_SETTINGS, DEFAULT_THRESHOLDS, HARD_LIMITS, compareVersions, decideBlastRadius, decideRate, evaluateHealth,
  formatToken, inOpenRing, matchesProtected, offlineCode, offlineCodeVerifier, ringBucket, settingsFromRow, tokenSigningBytes,
  validateRings, validateSettings, validateThresholds, COMMAND_FEATURE, SAFE_MODE_FEATURES,
} from './guard-core';
import { hasSigningDomain } from '../agent-control/wire/canonical';

describe('agent guard core (lane agentctl)', () => {
  it('settings stay within the hard limits; nothing is clamped', () => {
    expect(validateSettings(DEFAULT_SETTINGS, { blast_radius: { max_devices: 20 } })).toMatchObject({ blast_radius: { max_devices: 20, max_fleet_percent: 10 } });
    expect(validateSettings(DEFAULT_SETTINGS, { blast_radius: { max_devices: HARD_LIMITS.blast_max_devices + 1 } })).toMatch(/hard limit/);
    expect(validateSettings(DEFAULT_SETTINGS, { blast_radius: { max_fleet_percent: 51 } })).toMatch(/hard limit/);
    expect(validateSettings(DEFAULT_SETTINGS, { rate_limits: { per_device_per_hour: 101 } })).toMatch(/hard limit/);
    expect(validateSettings(DEFAULT_SETTINGS, { circuit_breaker: { crash_window: '1m' } })).toMatch(/crash_window/);
    expect(validateSettings(DEFAULT_SETTINGS, { nonsense: 1 })).toMatch(/unknown setting/);
    expect(validateSettings(DEFAULT_SETTINGS, { protected_tags: ['Bad Tag'] })).toMatch(/protected_tags/);
    expect(settingsFromRow({ blast_radius: { max_devices: 9999 } })).toEqual(DEFAULT_SETTINGS);
  });

  it('blast radius: within limits, needs approval, waves, hard cap', () => {
    const s = DEFAULT_SETTINGS.blast_radius;
    expect(decideBlastRadius({ devicesInWindow: 3, deviceAlreadyCounted: false, activeFleet: 1000, settings: s })).toEqual({ ok: true, rule: 'within_limits' });
    const need = decideBlastRadius({ devicesInWindow: 10, deviceAlreadyCounted: false, activeFleet: 1000, settings: s });
    expect(need).toMatchObject({ ok: false, rule: 'needs_approval' });
    expect(decideBlastRadius({ devicesInWindow: 10, deviceAlreadyCounted: true, activeFleet: 1000, settings: s }).ok).toBe(true);
    const approval = { max_devices: 50, wave_size: 5, wave_interval_minutes: 30, devicesInWave: 2 };
    expect(decideBlastRadius({ devicesInWindow: 10, deviceAlreadyCounted: false, activeFleet: 1000, settings: s, approval })).toEqual({ ok: true, rule: 'approved_wave' });
    const full = decideBlastRadius({ devicesInWindow: 10, deviceAlreadyCounted: false, activeFleet: 1000, settings: s,
      approval: { ...approval, devicesInWave: 5, waveStartedAt: new Date('2026-12-18T10:00:00Z') } });
    expect(full).toMatchObject({ ok: false, rule: 'wave_full', next_wave_at: '2026-12-18T10:30:00.000Z' });
    expect(decideBlastRadius({ devicesInWindow: 60, deviceAlreadyCounted: false, activeFleet: 1000, settings: s, approval }))
      .toMatchObject({ ok: false, rule: 'approval_exhausted' });
    expect(decideBlastRadius({ devicesInWindow: 2000, deviceAlreadyCounted: false, activeFleet: 100000, settings: s, approval: { ...approval, max_devices: 5000 } }))
      .toMatchObject({ ok: false, rule: 'hard_cap' });
    // 11% of a 100-device fleet needs approval even under 10 devices? No: 10 devices max; 11 devices is both.
    expect(decideBlastRadius({ devicesInWindow: 0, deviceAlreadyCounted: false, activeFleet: 1, settings: s }).ok).toBe(true);
  });

  it('rate limits per tenant, operator and device', () => {
    const limits = DEFAULT_SETTINGS.rate_limits;
    expect(decideRate({ tenant: 0, operator: 0, device: 0, limits })).toEqual({ ok: true });
    expect(decideRate({ tenant: 300, operator: 0, device: 0, limits })).toMatchObject({ ok: false, rule: 'rate_limit_tenant' });
    expect(decideRate({ tenant: 1, operator: 100, device: 0, limits })).toMatchObject({ ok: false, rule: 'rate_limit_operator' });
    expect(decideRate({ tenant: 1, operator: 1, device: 60, limits })).toMatchObject({ ok: false, rule: 'rate_limit_device' });
  });

  it('protected processes and paths', () => {
    expect(matchesProtected('TERMINATE_PROCESS', { processName: 'LSASS.EXE', pid: '9' }, ['lsass.exe'], [])).toMatch(/protected process/);
    expect(matchesProtected('QUARANTINE_FILE', { path: 'C:\\Windows\\NTDS\\ntds.dit' }, [], ['C:\\Windows\\NTDS'])).toMatch(/protected path/);
    expect(matchesProtected('QUARANTINE_FILE', { path: '/srv/dbx/file' }, [], ['/srv/db'])).toBeNull();
    expect(matchesProtected('BLOCK_HASH', { sha256: 'ab' }, ['x'], ['/'])).toBeNull();
  });

  it('features mirror the agent: safe mode keeps isolation', () => {
    expect(SAFE_MODE_FEATURES).not.toContain('isolation');
    expect(COMMAND_FEATURE.ISOLATE_ENDPOINT).toBe('isolation');
    expect(COMMAND_FEATURE.RELEASE_ISOLATION).toBeUndefined();
  });

  it('rings: validation, stable buckets, cumulative membership', () => {
    expect(validateRings(undefined)).toEqual(DEFAULT_RINGS);
    expect(validateRings([{ name: 'pilot', percent: 50 }, { name: 'broad', percent: 40 }])).toMatch(/cumulative/);
    expect(validateRings([{ name: 'pilot', percent: 50 }])).toMatch(/100/);
    expect(ringBucket('r', 'd')).toBe(ringBucket('r', 'd'));
    let inPilot = 0;
    let inEarly = 0;
    for (let i = 0; i < 2000; i++) {
      if (inOpenRing(DEFAULT_RINGS, 0, 'roll-1', `dev-${i}`)) inPilot++;
      if (inOpenRing(DEFAULT_RINGS, 1, 'roll-1', `dev-${i}`)) inEarly++;
    }
    expect(inPilot).toBeGreaterThan(40);
    expect(inPilot).toBeLessThan(170);
    expect(inEarly).toBeGreaterThan(inPilot);
    expect(inOpenRing(DEFAULT_RINGS, 2, 'roll-1', 'any')).toBe(true);
    expect(inOpenRing(DEFAULT_RINGS, 0, 'roll-1', 'x', true)).toBe(true);
  });

  it('ring health and thresholds', () => {
    expect(validateThresholds({ max_crash_rate: -1 })).toMatch(/max_crash_rate/);
    expect(evaluateHealth({ devices: 1, crashes: 2, hours: 0.1, cpu_over: 0, silent: 0 }, DEFAULT_THRESHOLDS))
      .toMatchObject({ healthy: false, crash_rate: 2 });
    expect(evaluateHealth({ devices: 10, crashes: 0, hours: 2, cpu_over: 1, silent: 1 }, DEFAULT_THRESHOLDS).healthy).toBe(true);
    expect(evaluateHealth({ devices: 10, crashes: 0, hours: 2, cpu_over: 3, silent: 0 }, DEFAULT_THRESHOLDS).breaches[0]).toMatch(/CPU/);
    expect(compareVersions('2026.12.18.2', '2026.12.18.10')).toBe(-1);
  });

  it('uninstall tokens: golden bytes shared with Go, signed by the command key domain', () => {
    const bytes = tokenSigningBytes('t-1', 'DEV-1', 'ten-1', 'uninstall', 1800000000, 1800003600);
    expect(bytes.toString()).toBe('29:securityiq-uninstall-token-v1\n3:t-1\n5:DEV-1\n5:ten-1\n9:uninstall\n10:1800000000\n10:1800003600\n');
    expect(hasSigningDomain(bytes)).toBe(true);
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const sig = sign(null, bytes, privateKey);
    const token = formatToken(bytes, sig);
    expect(token.startsWith('siq-ut1.')).toBe(true);
    const [, p, s] = token.split('.');
    expect(verify(null, Buffer.from(p, 'base64url'), publicKey, Buffer.from(s, 'base64url'))).toBe(true);
  });

  it('offline codes: grouped base32, verifier matches the Go golden vector', () => {
    const code = offlineCode(Buffer.alloc(32, 7), 'DEV-1', 1);
    expect(code).toMatch(/^[A-Z2-7]{5}-[A-Z2-7]{5}-[A-Z2-7]{5}-[A-Z2-7]{5}$/);
    expect(offlineCode(Buffer.alloc(32, 7), 'DEV-1', 2)).not.toBe(code);
    expect(offlineCodeVerifier('ABCDE-FGHIJ-KLMNO-PQRST', 'DEV-1', 'g1')).toBe('7c3429344e20d1855a6a439128cdd5d99c214c74e20ad02808664ef4aa508fcf');
    expect(offlineCodeVerifier('abcde fghij klmno pqrst', 'DEV-1', 'g1')).toBe('7c3429344e20d1855a6a439128cdd5d99c214c74e20ad02808664ef4aa508fcf');
  });
});

describe('App Control enforce-only gate (decision 17)', () => {
  it('only enforce mode is a guarded, protected command', () => {
    const { enforceOnly, COMMAND_FEATURE, PROTECTED_TYPES, FEATURES } = require('./guard-core');
    expect(enforceOnly('APPLY_APP_CONTROL_POLICY', { mode: 'audit' })).toBe(true);
    expect(enforceOnly('APPLY_APP_CONTROL_POLICY', { mode: 'enforce' })).toBe(false);
    expect(enforceOnly('APPLY_FIREWALL_POLICY', {})).toBe(false);
    expect(COMMAND_FEATURE.APPLY_APP_CONTROL_POLICY).toBe('app_control');
    expect(PROTECTED_TYPES).toContain('APPLY_APP_CONTROL_POLICY');
    expect(FEATURES).toContain('app_control');
  });
});

describe('ransomware guard and BitLocker (decision 17)', () => {
  it('ransomware_guard is a feature safe mode turns off; ENABLE_BITLOCKER is config_enforce', () => {
    const { COMMAND_FEATURE, FEATURES, SAFE_MODE_FEATURES } = require('./guard-core');
    expect(FEATURES).toContain('ransomware_guard');
    expect(SAFE_MODE_FEATURES).toContain('ransomware_guard');
    expect(COMMAND_FEATURE.ENABLE_BITLOCKER).toBe('config_enforce');
    expect(COMMAND_FEATURE.ESCROW_BITLOCKER_KEY).toBeUndefined();
  });
});

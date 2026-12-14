import {
  EDR_CAPABILITIES, NATIVE_OS_CONTROLS, PREVENTION_CAPABILITIES,
  assessEdr, assessPrevention,
} from './prevention-posture';

/**
 * These tests exist to stop a future contributor quietly raising a claim.
 *
 * Every other spec in the repository asserts that code does what it says.
 * This one asserts that the product does NOT say more than it does — which is
 * a requirement in exactly the same way, and a much easier one to erode.
 */
describe('no capability claims parity with a commercial NGAV', () => {
  it('scores nothing 5 out of 5', () => {
    for (const c of [...PREVENTION_CAPABILITIES, ...EDR_CAPABILITIES]) {
      expect(c.score).toBeLessThan(5);
      expect(c.score).toBeGreaterThanOrEqual(0);
    }
    expect(assessPrevention().score).toBeLessThan(5);
    expect(assessEdr().score).toBeLessThan(5);
  });

  it('keeps ML-based prevention scored as the gap it is', () => {
    const ml = PREVENTION_CAPABILITIES.find((c) => c.key === 'ml_prevention')!;
    expect(ml.coverage).toBe('gap');
    expect(ml.score).toBeLessThanOrEqual(1);
    expect(ml.components).toHaveLength(0);
  });

  it('keeps kernel-level enforcement scored as the gap it is', () => {
    const kernel = PREVENTION_CAPABILITIES.find((c) => c.key === 'kernel_prevention')!;
    expect(kernel.coverage).toBe('gap');
    expect(kernel.score).toBeLessThanOrEqual(1);
  });

  it('attributes exploit mitigation to the OS, not to SecurityIQ', () => {
    const exploit = PREVENTION_CAPABILITIES.find((c) => c.key === 'exploit_mitigation')!;
    expect(exploit.coverage).toBe('native_os_only');
    expect(exploit.implementation).toMatch(/native OS controls/i);
  });

  it('names a remaining gap for every prevention capability, including the covered ones', () => {
    for (const c of PREVENTION_CAPABILITIES) {
      expect(c.remainingGap.length).toBeGreaterThan(20);
    }
  });

  it('carries the disclaimer on the prevention assessment itself', () => {
    const assessment = assessPrevention();
    expect(assessment.disclaimer).toMatch(/NOT equivalent to CrowdStrike Falcon Prevent/);
    expect(assessment.statement).toMatch(/^PARTIAL/);
  });

  it('describes the agent\'s own EDR capabilities, without claiming equivalence', () => {
    const statement = assessEdr().statement;
    expect(statement).toMatch(/SecurityIQ agent/);
    expect(statement).toMatch(/telemetry/);
    expect(statement).toMatch(/isolate, kill, block, quarantine and\s+automatic quarantine/);
    expect(statement).not.toMatch(/equivalent|parity|same as|replaces CrowdStrike/i);
  });

  it('carries the honest gaps as footnotes on both assessments', () => {
    for (const a of [assessEdr(), assessPrevention()]) {
      const gaps = a.gaps.join(' ');
      expect(gaps).toMatch(/No machine-learning prevention/);
      expect(gaps).toMatch(/macOS without the Endpoint Security entitlement/);
    }
  });

  it('names no open-source tool anywhere in the capability statement', () => {
    const text = JSON.stringify([assessEdr(), assessPrevention()]);
    expect(text).not.toMatch(/wazuh|velociraptor|osquery|clamav|greenbone|openvas|awx|ansible|netbird|openziti|zscaler/i);
  });

  it('says where every capability has actually run', () => {
    for (const c of [...PREVENTION_CAPABILITIES, ...EDR_CAPABILITIES]) {
      expect(c.verification.length).toBeGreaterThan(5);
    }
  });
});

describe('the assessments land near their stated targets', () => {
  it('scores EDR below its target of 4 until the modules have run on VMs', () => {
    const edr = assessEdr();
    expect(edr.target).toBe(4);
    expect(edr.score).toBeGreaterThanOrEqual(2.5);
    expect(edr.score).toBeLessThan(edr.target);
  });

  it('scores next-gen AV / exploit prevention around 2', () => {
    const prevention = assessPrevention();
    expect(prevention.target).toBe(2);
    expect(prevention.score).toBeGreaterThanOrEqual(1.5);
    expect(prevention.score).toBeLessThanOrEqual(2.4);
  });

  it('derives the headline from the capability scores rather than asserting it', () => {
    const mean = EDR_CAPABILITIES.reduce((t, c) => t + c.score, 0) / EDR_CAPABILITIES.length;
    expect(assessEdr().score).toBeCloseTo(Math.round(mean * 10) / 10, 5);
  });

  it('states the limitations that make the EDR score honest', () => {
    const limitations = assessEdr().limitations.join(' ');
    expect(limitations).toMatch(/sampled/i);
    expect(limitations).toMatch(/local administrator/i);
    expect(limitations).toMatch(/sheds optional events/i);
  });
});

describe('native OS controls are monitored, never disabled', () => {
  it('grants SecurityIQ only monitor or monitor_and_recommend', () => {
    for (const c of NATIVE_OS_CONTROLS) {
      expect(['monitor', 'monitor_and_recommend']).toContain(c.securityIqRole);
    }
  });

  it('covers all three platforms', () => {
    const platforms = new Set(NATIVE_OS_CONTROLS.map((c) => c.platform));
    expect(platforms).toEqual(new Set(['windows', 'darwin', 'linux']));
  });

  it('says how each control is observed, so nothing is claimed without a source', () => {
    for (const c of NATIVE_OS_CONTROLS) {
      expect(c.observedVia.length).toBeGreaterThan(5);
    }
  });

  it('includes the exploit-mitigation controls the gap analysis relies on', () => {
    const keys = NATIVE_OS_CONTROLS.map((c) => c.key);
    expect(keys).toContain('windows_exploit_protection');
    expect(keys).toContain('windows_asr');
    expect(keys).toContain('macos_gatekeeper');
    expect(keys).toContain('linux_selinux');
  });
});

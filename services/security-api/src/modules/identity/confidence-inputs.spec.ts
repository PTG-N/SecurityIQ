import { deriveIdentityConfidenceInput, EvidenceSource } from './confidence-inputs';
import { scoreIdentityConfidence } from '../scoring/identity-confidence';

const NOW = new Date('2026-05-12T10:30:00Z');

const agentSource = (overrides: Partial<EvidenceSource> = {}): EvidenceSource => ({
  system: 'securityiq-agent',
  authority: 'authoritative',
  observedAt: new Date('2026-05-12T10:00:00Z'),
  claims: { hostname: 'FIN-WKS-027', platform: 'darwin', serial: 'C02ZX9' },
  ...overrides,
});

describe('completeness', () => {
  it('scores a full profile at 100', () => {
    const input = deriveIdentityConfidenceInput({
      attributes: {
        hostname: 'a', platform: 'b', osVersion: 'c', serial: 'd',
        primaryOwner: 'e', businessUnit: 'f', networkZone: 'g', managementSystem: 'h',
      },
      sources: [agentSource()], now: NOW,
    });
    expect(input.completeness).toBe(100);
  });

  it('scores a bare hostname-only profile low', () => {
    const input = deriveIdentityConfidenceInput({
      attributes: { hostname: 'a' }, sources: [agentSource()], now: NOW,
    });
    expect(input.completeness).toBeLessThan(20);
  });

  it('treats empty string as absent, not present', () => {
    const input = deriveIdentityConfidenceInput({
      attributes: { hostname: 'a', platform: '', osVersion: null }, sources: [agentSource()], now: NOW,
    });
    expect(input.completeness).toBe(13); // 1 of 8
  });
});

describe('freshness', () => {
  it('gives full marks to evidence under an hour old', () => {
    const input = deriveIdentityConfidenceInput({
      attributes: {}, now: NOW,
      sources: [agentSource({ observedAt: new Date('2026-05-12T10:00:00Z') })],
    });
    expect(input.freshness).toBe(100);
  });

  it('gives zero to evidence older than a week', () => {
    const input = deriveIdentityConfidenceInput({
      attributes: {}, now: NOW,
      sources: [agentSource({ observedAt: new Date('2026-05-01T10:00:00Z') })],
    });
    expect(input.freshness).toBe(0);
  });

  it('decays between the two', () => {
    const input = deriveIdentityConfidenceInput({
      attributes: {}, now: NOW,
      sources: [agentSource({ observedAt: new Date('2026-05-10T10:00:00Z') })],
    });
    expect(input.freshness).toBeGreaterThan(0);
    expect(input.freshness).toBeLessThan(100);
  });
});

describe('cross-source consistency', () => {
  it('does not let a single source corroborate itself', () => {
    const input = deriveIdentityConfidenceInput({
      attributes: {}, sources: [agentSource()], now: NOW,
    });
    expect(input.crossSourceConsistency).toBe(60);
  });

  it('scores full agreement across two independent sources at 100', () => {
    const input = deriveIdentityConfidenceInput({
      attributes: {}, now: NOW,
      sources: [
        agentSource(),
        { system: 'intune', authority: 'authoritative', observedAt: NOW,
          claims: { hostname: 'FIN-WKS-027', platform: 'darwin', serial: 'C02ZX9' } },
      ],
    });
    expect(input.crossSourceConsistency).toBe(100);
  });

  it('penalises conflicting claims', () => {
    const input = deriveIdentityConfidenceInput({
      attributes: {}, now: NOW,
      sources: [
        agentSource(),
        { system: 'cmdb', authority: 'corroborating', observedAt: NOW,
          claims: { hostname: 'OLD-NAME', platform: 'darwin', serial: 'C02ZX9' } },
      ],
    });
    expect(input.crossSourceConsistency).toBe(67); // 2 of 3 attributes agree
  });
});

describe('verification strength', () => {
  it('rates a TPM-sealed key far above a software key', () => {
    const tpm = deriveIdentityConfidenceInput({ attributes: {}, sources: [agentSource()], keyBackend: 'tpm2', now: NOW });
    const soft = deriveIdentityConfidenceInput({ attributes: {}, sources: [agentSource()], keyBackend: 'software', now: NOW });
    expect(tpm.verificationStrength).toBeGreaterThan(soft.verificationStrength + 30);
  });
});

describe('adjustments', () => {
  it('penalises an unmanaged device', () => {
    const input = deriveIdentityConfidenceInput({
      attributes: {}, sources: [agentSource()], mdmEnrolled: false, now: NOW,
    });
    expect(input.adjustments.some((a) => a.reason.match(/not enrolled in MDM/))).toBe(true);
  });

  it('penalises a stale secondary source but not a stale authoritative one', () => {
    const stale = new Date('2026-01-01T00:00:00Z');
    const secondary = deriveIdentityConfidenceInput({
      attributes: {}, now: NOW, mdmEnrolled: true,
      sources: [{ system: 'cmdb', authority: 'corroborating', observedAt: stale, claims: {} }],
    });
    expect(secondary.adjustments.some((a) => a.label.match(/Stale secondary/))).toBe(true);

    const authoritative = deriveIdentityConfidenceInput({
      attributes: {}, now: NOW, mdmEnrolled: true,
      sources: [{ system: 'entra', authority: 'authoritative', observedAt: stale, claims: {} }],
    });
    expect(authoritative.adjustments.some((a) => a.label.match(/Stale secondary/))).toBe(false);
  });
});

describe('end-to-end derivation', () => {
  it('a well-managed, corroborated, TPM-backed device reaches TRUSTED', () => {
    const input = deriveIdentityConfidenceInput({
      attributes: {
        hostname: 'FIN-WKS-027', platform: 'windows', osVersion: '11 23H2', serial: 'C02ZX9',
        primaryOwner: 'maya.chen@corp.com', businessUnit: 'Finance',
        networkZone: 'Corp-User', managementSystem: 'Intune',
      },
      sources: [
        agentSource({ observedAt: new Date('2026-05-12T10:25:00Z') }),
        { system: 'intune', authority: 'authoritative', observedAt: new Date('2026-05-12T10:20:00Z'),
          claims: { hostname: 'FIN-WKS-027', platform: 'windows', serial: 'C02ZX9' } },
      ],
      keyBackend: 'tpm2', mdmEnrolled: true, signedDeviceCertificate: true, now: NOW,
    });
    const result = scoreIdentityConfidence(input);
    expect(result.band).toBe('TRUSTED');
  });

  it('an unmanaged device seen once a month ago does not reach TRUSTED', () => {
    const input = deriveIdentityConfidenceInput({
      attributes: { hostname: 'UNKNOWN-1' },
      sources: [agentSource({ authority: 'inferred', observedAt: new Date('2026-04-01T00:00:00Z') })],
      keyBackend: 'software', mdmEnrolled: false, now: NOW,
    });
    const result = scoreIdentityConfidence(input);
    expect(['UNRESOLVED', 'WEAK', 'PROVISIONAL']).toContain(result.band);
  });
});

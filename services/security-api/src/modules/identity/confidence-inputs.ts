/**
 * Derive D1 identity-confidence components from observed evidence.
 *
 * The scoring model (p.10) defines the weights; it does not define how you get
 * from raw evidence to a 0-100 component score. That mapping is a
 * RECOMMENDATION and is deliberately isolated here so it can be tuned without
 * touching the published arithmetic.
 */
import { IdentityConfidenceInput } from '../scoring/identity-confidence';
import { Adjustment } from '../scoring/bands';

/** The identity attributes that constitute a complete endpoint profile (p.8). */
export const REQUIRED_IDENTITY_ATTRIBUTES = [
  'hostname', 'platform', 'osVersion', 'serial',
  'primaryOwner', 'businessUnit', 'networkZone', 'managementSystem',
] as const;

export interface EvidenceSource {
  system: string;
  authority: 'authoritative' | 'corroborating' | 'inferred';
  observedAt: Date;
  /** Attribute values this source asserts, for consistency comparison. */
  claims: Record<string, unknown>;
}

export interface DeriveOptions {
  attributes: Record<string, unknown>;
  sources: EvidenceSource[];
  /** software | tpm2 | secure_enclave */
  keyBackend?: string;
  mdmEnrolled?: boolean;
  signedDeviceCertificate?: boolean;
  now?: Date;
}

const AUTHORITY_SCORE: Record<EvidenceSource['authority'], number> = {
  authoritative: 100,
  corroborating: 70,
  inferred: 40,
};

/** Verification strength is where cryptographic device identity pays off: a
 *  TPM-sealed key cannot be cloned onto another machine, a file on disk can. */
const KEY_BACKEND_SCORE: Record<string, number> = {
  secure_enclave: 95,
  tpm2: 95,
  software: 55,
};

export function deriveIdentityConfidenceInput(opts: DeriveOptions): IdentityConfidenceInput {
  const now = opts.now ?? new Date();

  return {
    completeness: completeness(opts.attributes),
    freshness: freshness(opts.sources, now),
    sourceAuthority: sourceAuthority(opts.sources),
    crossSourceConsistency: crossSourceConsistency(opts.sources),
    verificationStrength: verificationStrength(opts),
    adjustments: adjustments(opts, now),
  };
}

function completeness(attributes: Record<string, unknown>): number {
  const present = REQUIRED_IDENTITY_ATTRIBUTES.filter((key) => {
    const value = attributes[key];
    return value !== null && value !== undefined && value !== '';
  }).length;
  return Math.round((present / REQUIRED_IDENTITY_ATTRIBUTES.length) * 100);
}

/**
 * Freshness decays with the age of the MOST RECENT evidence — "recency of the
 * most relevant identity evidence" (p.10). Full marks under an hour, nothing
 * after a week.
 */
function freshness(sources: EvidenceSource[], now: Date): number {
  if (!sources.length) return 0;
  const newest = Math.min(...sources.map((s) => now.getTime() - s.observedAt.getTime()));
  const hours = newest / 36e5;
  if (hours <= 1) return 100;
  if (hours >= 168) return 0;
  return Math.round(100 * (1 - (hours - 1) / (168 - 1)));
}

/** Weighted toward the single most authoritative source, because one
 *  authoritative claim beats five inferred ones. */
function sourceAuthority(sources: EvidenceSource[]): number {
  if (!sources.length) return 0;
  const best = Math.max(...sources.map((s) => AUTHORITY_SCORE[s.authority]));
  const mean =
    sources.reduce((total, s) => total + AUTHORITY_SCORE[s.authority], 0) / sources.length;
  return Math.round(best * 0.7 + mean * 0.3);
}

/**
 * Agreement across INDEPENDENT sources. A single source cannot corroborate
 * itself, so one source scores 60 rather than 100 — the claim is unchallenged,
 * not confirmed.
 */
function crossSourceConsistency(sources: EvidenceSource[]): number {
  if (sources.length === 0) return 0;
  if (sources.length === 1) return 60;

  const attributes = new Set<string>();
  sources.forEach((s) => Object.keys(s.claims).forEach((k) => attributes.add(k)));

  let comparable = 0;
  let agreeing = 0;
  for (const attribute of attributes) {
    const values = sources
      .map((s) => s.claims[attribute])
      .filter((v) => v !== undefined && v !== null && v !== '');
    if (values.length < 2) continue;
    comparable++;
    const distinct = new Set(values.map((v) => String(v).toLowerCase()));
    if (distinct.size === 1) agreeing++;
  }
  if (comparable === 0) return 60;
  return Math.round((agreeing / comparable) * 100);
}

function verificationStrength(opts: DeriveOptions): number {
  let score = KEY_BACKEND_SCORE[opts.keyBackend ?? 'software'] ?? 55;
  if (opts.signedDeviceCertificate) score += 5;
  if (opts.mdmEnrolled) score += 5;
  return Math.min(100, score);
}

/**
 * Explicit boosters and penalties (p.10 explainability card). These are shown
 * to the analyst verbatim, so the wording is part of the product.
 */
function adjustments(opts: DeriveOptions, now: Date): Adjustment[] {
  const out: Adjustment[] = [];

  if (opts.signedDeviceCertificate) {
    out.push({ label: 'Signed attestation bonus', delta: +1.5,
      reason: 'Signed device certificate (valid and trusted)' });
  }

  for (const source of opts.sources) {
    const days = (now.getTime() - source.observedAt.getTime()) / 864e5;
    if (source.authority !== 'authoritative' && days > 30) {
      out.push({ label: 'Stale secondary source penalty', delta: -1.0,
        reason: `Stale ${source.system} record (last updated ${Math.round(days)} days ago)` });
    }
  }

  if (!opts.mdmEnrolled) {
    out.push({ label: 'Unmanaged device penalty', delta: -2.0,
      reason: 'Device is not enrolled in MDM; management authority cannot be confirmed' });
  }

  return out;
}

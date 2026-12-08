import * as crypto from 'crypto';

/**
 * Tamper-evident audit chain.
 *
 * The compendium requires immutable policy history stored WORM (p.31),
 * tamper-evident telemetry (p.18) and "preserve audit evidence - do not delete
 * or alter raw events or artifacts" (p.29). A plain audit table satisfies none
 * of those: anyone with UPDATE can rewrite history silently.
 *
 * Each record carries the hash of the previous record, so altering or removing
 * any row breaks verification from that point forward. This does not PREVENT
 * tampering - it makes tampering detectable, which is what "tamper-evident"
 * means and what an auditor actually asks for.
 */
export interface ChainableRecord {
  id: string;
  tenantId: string;
  occurredAt: Date;
  actor: string;
  action: string;
  targetType: string;
  targetId: string;
  payload: unknown;
  previousHash: string | null;
  hash?: string;
}

export const GENESIS_HASH = '0'.repeat(64);

/** Field separator that cannot appear in any of the hashed values. */
const SEP = '\u001f';

/**
 * Deterministic hash over the record's immutable fields. Field order is fixed
 * and explicit - relying on JSON.stringify key order would make the chain
 * depend on object construction order, which is a subtle way to break it.
 */
export function computeHash(record: ChainableRecord): string {
  const canonical = [
    record.id,
    record.tenantId,
    record.occurredAt.toISOString(),
    record.actor,
    record.action,
    record.targetType,
    record.targetId,
    stableStringify(record.payload),
    record.previousHash ?? GENESIS_HASH,
  ].join(SEP);

  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

/** Verify a contiguous chain. Returns the index of the first broken link. */
export function verifyChain(records: ChainableRecord[]): {
  valid: boolean;
  brokenAtIndex?: number;
  reason?: string;
} {
  let previous = GENESIS_HASH;
  for (let i = 0; i < records.length; i++) {
    const record = records[i];
    if ((record.previousHash ?? GENESIS_HASH) !== previous) {
      return {
        valid: false,
        brokenAtIndex: i,
        reason: `record ${record.id} points at ${record.previousHash}, expected ${previous}`,
      };
    }
    const recomputed = computeHash(record);
    if (recomputed !== record.hash) {
      return {
        valid: false,
        brokenAtIndex: i,
        reason: `record ${record.id} content does not match its hash - it has been altered`,
      };
    }
    previous = record.hash;
  }
  return { valid: true };
}

/**
 * Stable JSON: keys sorted recursively so the same content always hashes
 * identically regardless of how the object was built.
 */
export function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';

  // Dates MUST serialize the way they survive a JSONB round-trip.
  //
  // Without this, a Date recurses as a plain object — it has no own enumerable
  // keys — and hashes as `{}` at append time, while the same field read back
  // from JSONB is an ISO string and hashes differently. The chain then reports
  // tampering on a record nobody touched, which is worse than no chain at all:
  // a tamper-evident log that cries wolf gets ignored.
  if (value instanceof Date) return JSON.stringify(value.toISOString());

  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  const entries = Object.keys(value as object)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${stableStringify((value as any)[k])}`);
  return `{${entries.join(',')}}`;
}

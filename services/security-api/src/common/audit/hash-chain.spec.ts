import { ChainableRecord, GENESIS_HASH, computeHash, stableStringify, verifyChain } from './hash-chain';

function link(id: string, previousHash: string | null, payload: unknown = { ok: true }): ChainableRecord {
  const record: ChainableRecord = {
    id,
    tenantId: 't1',
    occurredAt: new Date('2026-05-12T10:00:00Z'),
    actor: 'user-a',
    action: 'policy.approve',
    targetType: 'policy',
    targetId: 'POL-AI-014',
    payload,
    previousHash,
  };
  record.hash = computeHash(record);
  return record;
}

describe('audit hash chain', () => {
  it('verifies an intact chain', () => {
    const a = link('1', GENESIS_HASH);
    const b = link('2', a.hash);
    const c = link('3', b.hash);
    expect(verifyChain([a, b, c]).valid).toBe(true);
  });

  it('detects an altered record', () => {
    const a = link('1', GENESIS_HASH);
    const b = link('2', a.hash);
    (b as any).action = 'policy.reject'; // silent edit after the fact
    const result = verifyChain([a, b]);
    expect(result.valid).toBe(false);
    expect(result.brokenAtIndex).toBe(1);
    expect(result.reason).toMatch(/has been altered/);
  });

  it('detects a removed record', () => {
    const a = link('1', GENESIS_HASH);
    const b = link('2', a.hash);
    const c = link('3', b.hash);
    const result = verifyChain([a, c]); // b deleted
    expect(result.valid).toBe(false);
    expect(result.brokenAtIndex).toBe(1);
  });

  it('detects a reordered chain', () => {
    const a = link('1', GENESIS_HASH);
    const b = link('2', a.hash);
    expect(verifyChain([b, a]).valid).toBe(false);
  });

  it('hashes payload content independently of key order', () => {
    const one = link('1', GENESIS_HASH, { alpha: 1, beta: 2 });
    const two = link('1', GENESIS_HASH, { beta: 2, alpha: 1 });
    expect(one.hash).toBe(two.hash);
  });

  it('produces different hashes for different content', () => {
    expect(link('1', GENESIS_HASH, { a: 1 }).hash).not.toBe(link('1', GENESIS_HASH, { a: 2 }).hash);
  });
});

describe('stableStringify', () => {
  it('sorts nested keys', () => {
    expect(stableStringify({ b: { d: 1, c: 2 }, a: [3, { f: 1, e: 2 }] })).toBe(
      '{"a":[3,{"e":2,"f":1}],"b":{"c":2,"d":1}}',
    );
  });
});


describe('JSONB round-trip stability (regression)', () => {
  // A validated remediation writes `validatedAt` as a Date. Before the fix,
  // that record hashed as {} at append time and as an ISO string when read back
  // from JSONB, so the chain reported tampering on a record nobody touched — a
  // tamper-evident log that cries wolf gets ignored, which is worse than none.
  it('hashes a Date identically to the ISO string it becomes in JSONB', () => {
    const at = new Date('2026-08-20T06:40:19.870Z');
    expect(stableStringify({ validatedAt: at }))
      .toEqual(stableStringify({ validatedAt: at.toISOString() }));
  });

  it('handles nested and array-embedded Dates', () => {
    const at = new Date('2026-01-01T00:00:00.000Z');
    expect(stableStringify({ a: { b: at } })).toEqual(stableStringify({ a: { b: at.toISOString() } }));
    expect(stableStringify([at])).toEqual(stableStringify([at.toISOString()]));
  });

  it('keeps a record verifiable across a Date round-trip', () => {
    const base = {
      id: 'r1', tenantId: 't1', occurredAt: new Date('2026-05-12T10:00:00.000Z'),
      actor: 'u1', action: 'remediation.validated',
      targetType: 'vulnerability', targetId: 'VULN-1', previousHash: null,
    };
    const written = { ...base, payload: { validatedAt: new Date('2026-05-12T10:00:00.000Z') } };
    const readBack = { ...base, payload: { validatedAt: '2026-05-12T10:00:00.000Z' } };
    expect(computeHash(written as any)).toEqual(computeHash(readBack as any));
  });
});

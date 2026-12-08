import { PolicyEngine } from './policy.engine';
import { PolicyRequest } from './decision';

const engine = new PolicyEngine();
const AT = new Date('2026-05-12T10:00:00Z');

function req(o: Partial<PolicyRequest>): PolicyRequest {
  return {
    kind: 'data_movement',
    actor: { type: 'user', id: 'maya.chen' },
    evaluatedAt: AT,
    ...o,
  } as PolicyRequest;
}

// ── Required scenario 1 ──────────────────────────────────────────────────────
describe('scenario 1 · sensitive data → trusted destination → ALLOW', () => {
  it('permits restricted data to an approved destination', () => {
    const result = engine.evaluate(req({
      resource: { id: 'payroll.csv', classification: 'restricted' },
      destination: { id: 'finance-erp.internal', trustState: 'APPROVED', internal: true },
      device: { deviceId: 'E-1', failingCriticalControls: 0 },
      actor: { type: 'user', id: 'maya.chen', identityConfidence: 95 },
    }));
    // MONITOR is an allow with a record kept — not a denial.
    expect(result.decision).toBe('MONITOR');
    expect(result.recommendedActions).toHaveLength(0);
    expect(result.matched.map((m) => m.ruleId)).toContain('DS-002');
  });
});

// ── Required scenario 2 ──────────────────────────────────────────────────────
describe('scenario 2 · sensitive data → untrusted destination → BLOCK/RESTRICT', () => {
  it('BLOCKS restricted data to an unverified destination', () => {
    const result = engine.evaluate(req({
      resource: { id: 'payroll.csv', classification: 'restricted' },
      destination: { id: 'api-share-sync.example', trustState: 'UNVERIFIED' },
      actor: { type: 'user', id: 'maya.chen', identityConfidence: 95 },
    }));
    expect(result.decision).toBe('BLOCK');
    expect(result.recommendedActions).toContain('BLOCK_ACCESS');
    expect(result.explanation).toMatch(/DS-001/);
  });

  it('RESTRICTS confidential data rather than blocking it outright', () => {
    const result = engine.evaluate(req({
      resource: { id: 'forecast.xlsx', classification: 'confidential' },
      destination: { id: 'unknown.example', trustState: 'UNVERIFIED' },
      actor: { type: 'user', id: 'maya.chen', identityConfidence: 95 },
    }));
    expect(result.decision).toBe('RESTRICT');
  });

  it('ignores public data entirely', () => {
    const result = engine.evaluate(req({
      resource: { id: 'brochure.pdf', classification: 'public' },
      destination: { id: 'anywhere.example', trustState: 'UNVERIFIED' },
    }));
    expect(result.decision).toBe('ALLOW');
    expect(result.matched).toHaveLength(0);
  });
});

// ── Required scenario 3 ──────────────────────────────────────────────────────
describe('scenario 3 · AI agent → authorized tool → ALLOW', () => {
  it('permits a declared tool', () => {
    const result = engine.evaluate(req({
      kind: 'agent_tool',
      actor: {
        type: 'ai_agent', id: 'FIN-RECON-01', owner: 'Finance Automation',
        authorizedTools: ['invoice_reader', 'erp_match'],
      },
      resource: { id: 'invoice_reader' },
    }));
    expect(result.decision).toBe('ALLOW');
    expect(result.matched.map((m) => m.ruleId)).toContain('AI-002');
  });
});

// ── Required scenario 4 ──────────────────────────────────────────────────────
describe('scenario 4 · AI agent → unauthorized tool → DENY + ALERT', () => {
  it('BLOCKS an undeclared tool and recommends revoking access', () => {
    const result = engine.evaluate(req({
      kind: 'agent_tool',
      actor: {
        type: 'ai_agent', id: 'FIN-RECON-01', owner: 'Finance Automation',
        authorizedTools: ['invoice_reader', 'erp_match'],
      },
      resource: { id: 'external_upload' },
    }));
    expect(result.decision).toBe('BLOCK');
    expect(result.recommendedActions).toEqual(
      expect.arrayContaining(['REVOKE_TOOL_ACCESS', 'DISABLE_AGENT_ACTION', 'CREATE_INCIDENT']),
    );
  });

  it('denies by default when an agent declared no tools at all', () => {
    const result = engine.evaluate(req({
      kind: 'agent_tool',
      actor: { type: 'ai_agent', id: 'SHADOW-1', owner: 'x' },
      resource: { id: 'anything' },
    }));
    expect(result.decision).toBe('BLOCK');
  });
});

// ── Required scenario 5 ──────────────────────────────────────────────────────
describe('scenario 5 · AI agent → sensitive data → risk evaluation', () => {
  it('BLOCKS out-of-scope access to sensitive data', () => {
    const result = engine.evaluate(req({
      kind: 'agent_data_access',
      actor: {
        type: 'ai_agent', id: 'FIN-RECON-01', owner: 'Finance Automation',
        authorizedDataScopes: ['FIN_INVOICES'],
      },
      resource: { id: 'payroll_hrs', classification: 'restricted', scope: 'HR_PAYROLL' },
    }));
    expect(result.decision).toBe('BLOCK');
    expect(result.matched.map((m) => m.ruleId)).toContain('AI-003');
  });

  it('permits in-scope access', () => {
    const result = engine.evaluate(req({
      kind: 'agent_data_access',
      actor: {
        type: 'ai_agent', id: 'FIN-RECON-01', owner: 'Finance Automation',
        authorizedDataScopes: ['FIN_INVOICES'],
      },
      resource: { id: 'ap_invoices', classification: 'confidential', scope: 'FIN_INVOICES' },
    }));
    expect(result.decision).toBe('ALLOW');
  });

  it('BLOCKS an agent sending sensitive data to an untrusted destination', () => {
    const result = engine.evaluate(req({
      kind: 'agent_destination',
      actor: { type: 'ai_agent', id: 'FIN-RECON-01', owner: 'Finance Automation' },
      resource: { id: 'payroll.csv', classification: 'restricted' },
      destination: { id: 'api-share-sync.example', trustState: 'UNVERIFIED' },
    }));
    expect(result.decision).toBe('BLOCK');
    expect(result.matched.map((m) => m.ruleId)).toContain('AI-004');
  });

  it('flags an unowned agent even when everything else is fine', () => {
    const result = engine.evaluate(req({
      kind: 'agent_data_access',
      actor: { type: 'ai_agent', id: 'SHADOW-1', owner: null, authorizedDataScopes: ['X'] },
      resource: { id: 'd', classification: 'internal', scope: 'X' },
    }));
    expect(result.decision).toBe('WARN');
    expect(result.matched.map((m) => m.ruleId)).toContain('AI-005');
  });
});

// ── Engine semantics ─────────────────────────────────────────────────────────
describe('decision combination', () => {
  it('takes the MOST restrictive decision, not the last matched', () => {
    const result = engine.evaluate(req({
      kind: 'agent_destination',
      actor: { type: 'ai_agent', id: 'A', owner: null },
      resource: { id: 'payroll.csv', classification: 'restricted' },
      destination: { id: 'bad.example', trustState: 'UNVERIFIED' },
    }));
    // AI-005 (unowned) yields RESTRICT; AI-004 and DS-001 yield BLOCK.
    expect(result.matched.length).toBeGreaterThan(1);
    expect(result.decision).toBe('BLOCK');
  });

  it('names the deciding rule in the explanation', () => {
    const result = engine.evaluate(req({
      resource: { id: 'x', classification: 'restricted' },
      destination: { id: 'bad.example', trustState: 'DENIED' },
    }));
    expect(result.explanation).toMatch(/DS-001/);
  });

  it('is deterministic', () => {
    const r = req({
      resource: { id: 'x', classification: 'restricted' },
      destination: { id: 'bad.example', trustState: 'UNVERIFIED' },
    });
    expect(JSON.stringify(engine.evaluate(r))).toEqual(JSON.stringify(engine.evaluate(r)));
  });

  it('allows by default when nothing matches, and says so', () => {
    const result = engine.evaluate(req({ resource: { id: 'x', classification: 'public' } }));
    expect(result.decision).toBe('ALLOW');
    expect(result.explanation).toMatch(/No policy rule matched/);
  });
});

describe('device posture and identity confidence', () => {
  it('RESTRICTS sensitive movement from a device failing two critical controls', () => {
    const result = engine.evaluate(req({
      resource: { id: 'x', classification: 'confidential' },
      destination: { id: 'erp.internal', trustState: 'APPROVED', internal: true },
      device: { deviceId: 'E-1', failingCriticalControls: 2 },
    }));
    expect(result.decision).toBe('RESTRICT');
    expect(result.matched.map((m) => m.ruleId)).toContain('DS-003');
  });

  it('RESTRICTS sensitive movement from a low-confidence identity', () => {
    const result = engine.evaluate(req({
      resource: { id: 'x', classification: 'restricted' },
      destination: { id: 'erp.internal', trustState: 'APPROVED', internal: true },
      actor: { type: 'user', id: 'u', identityConfidence: 73.25 },
    }));
    expect(result.matched.map((m) => m.ruleId)).toContain('DS-004');
    expect(result.decision).toBe('RESTRICT');
  });

  it('does not restrict when confidence is adequate', () => {
    const result = engine.evaluate(req({
      resource: { id: 'x', classification: 'restricted' },
      destination: { id: 'erp.internal', trustState: 'APPROVED', internal: true },
      actor: { type: 'user', id: 'u', identityConfidence: 93.8 },
    }));
    expect(result.matched.map((m) => m.ruleId)).not.toContain('DS-004');
  });
});

describe('bulk egress', () => {
  it('RESTRICTS more than 10 MB of sensitive data leaving externally', () => {
    const result = engine.evaluate(req({
      resource: { id: 'dump.sql', classification: 'confidential' },
      destination: { id: 'x.example', trustState: 'APPROVED', internal: false, volumeBytes: 50 * 1048576 },
    }));
    expect(result.matched.map((m) => m.ruleId)).toContain('DS-005');
  });

  it('does not restrict large internal transfers', () => {
    const result = engine.evaluate(req({
      resource: { id: 'dump.sql', classification: 'confidential' },
      destination: { id: 'backup.internal', trustState: 'APPROVED', internal: true, volumeBytes: 50 * 1048576 },
    }));
    expect(result.matched.map((m) => m.ruleId)).not.toContain('DS-005');
  });
});

describe('data risk contribution', () => {
  it('is zero when nothing was restricted', () => {
    expect(engine.dataRiskScore([]).score).toBe(0);
  });

  it('is driven by the worst decision, not the count', () => {
    const block = { decision: 'BLOCK', matched: [{ ruleId: 'DS-001', reason: 'r' }] } as any;
    const monitors = Array(20).fill({ decision: 'MONITOR', matched: [] }) as any;
    expect(engine.dataRiskScore(monitors).score).toBeLessThan(engine.dataRiskScore([block]).score);
  });

  it('lists the drivers behind the score', () => {
    const block = { decision: 'BLOCK', matched: [{ ruleId: 'DS-001', reason: 'sensitive to untrusted' }] } as any;
    expect(engine.dataRiskScore([block]).drivers[0]).toMatch(/DS-001/);
  });
});

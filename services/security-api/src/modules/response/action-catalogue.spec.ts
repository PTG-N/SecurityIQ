import { ACTION_CATALOGUE, isKnownAction, validateAction } from './action-catalogue';

describe('the catalogue is a closed set', () => {
  it('rejects arbitrary command execution by name', () => {
    for (const attempt of ['RUN_COMMAND', 'EXECUTE_SCRIPT', 'REMOTE_SHELL', 'EXEC', 'powershell']) {
      const result = validateAction(attempt, {});
      expect(result.valid).toBe(false);
      expect(result.errors[0]).toMatch(/arbitrary command execution is never permitted/);
    }
  });

  it('contains exactly the specified actions and nothing else', () => {
    expect(Object.keys(ACTION_CATALOGUE).sort()).toEqual([
      // EDR / endpoint
      'BLOCK_DOMAIN', 'BLOCK_HASH', 'BLOCK_IP', 'BLOCK_PROCESS',
      'ENABLE_ENCRYPTION', 'ENABLE_FIREWALL', 'ISOLATE_ENDPOINT',
      'QUARANTINE_FILE', 'RESTORE_CONFIGURATION', 'TERMINATE_PROCESS',
      // Data Security
      'BLOCK_ACCESS', 'PROTECT_DATA', 'RESTRICT_ACCESS',
      // AI Security
      'DISABLE_AGENT_ACTION', 'REVOKE_SESSION', 'REVOKE_TOOL_ACCESS',
      // Agentic SecOps
      'CREATE_INCIDENT', 'REQUEST_HUMAN_APPROVAL',
    ].sort());
  });

  it('declares no action that executes a caller-supplied command', () => {
    for (const spec of Object.values(ACTION_CATALOGUE)) {
      for (const p of spec.parameters) {
        expect(['command', 'script', 'shell', 'cmd', 'payload']).not.toContain(p.name);
      }
    }
  });

  it('never delegates to the endpoint agent — always to a managing system, the policy plane, or SecurityIQ itself', () => {
    for (const spec of Object.values(ACTION_CATALOGUE)) {
      expect(['mdm_delegate', 'edr_delegate', 'network_delegate', 'policy_enforce', 'internal', 'recommend'])
        .toContain(spec.mode);
    }
  });

  it('only fully automates actions that change nothing on an endpoint', () => {
    for (const spec of Object.values(ACTION_CATALOGUE)) {
      if (spec.maxAutomationLevel === 'automatic_low_impact') {
        expect(['internal', 'policy_enforce', 'mdm_delegate']).toContain(spec.mode);
      }
    }
  });
});

describe('new data / AI / SecOps actions', () => {
  it('validates BLOCK_ACCESS parameters', () => {
    expect(validateAction('BLOCK_ACCESS', { assetKey: 'payroll.csv', actorId: 'FIN-RECON-01' }).valid).toBe(true);
    expect(validateAction('BLOCK_ACCESS', { assetKey: 'payroll.csv' }).errors[0]).toMatch(/actorId/);
  });

  it('validates REVOKE_TOOL_ACCESS parameters', () => {
    expect(validateAction('REVOKE_TOOL_ACCESS', { agentKey: 'FIN-RECON-01', tool: 'external_upload' }).valid).toBe(true);
  });

  it('permits CREATE_INCIDENT to run automatically — it touches no endpoint', () => {
    expect(validateAction('CREATE_INCIDENT',
      { title: 'Agent exfiltration attempt', subjectId: 'FIN-RECON-01' }, 'automatic_low_impact').valid).toBe(true);
  });

  it('still refuses a smuggled command on a data action', () => {
    const result = validateAction('PROTECT_DATA',
      { assetKey: 'x', protection: 'encrypt', command: 'rm -rf /' } as any);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toMatch(/Unexpected parameter 'command'/);
  });
});

describe('parameter validation', () => {
  it('requires a valid SHA-256 for BLOCK_HASH', () => {
    expect(validateAction('BLOCK_HASH', { sha256: 'a'.repeat(64) }).valid).toBe(true);
    expect(validateAction('BLOCK_HASH', { sha256: 'nope' }).valid).toBe(false);
    expect(validateAction('BLOCK_HASH', {}).errors[0]).toMatch(/Missing required parameter 'sha256'/);
  });

  it('validates IP and domain formats', () => {
    expect(validateAction('BLOCK_IP', { address: '203.0.113.24' }).valid).toBe(true);
    expect(validateAction('BLOCK_IP', { address: 'not-an-ip' }).valid).toBe(false);
    expect(validateAction('BLOCK_DOMAIN', { domain: 'api-share-sync.example' }).valid).toBe(true);
    expect(validateAction('BLOCK_DOMAIN', { domain: 'no dots' }).valid).toBe(false);
  });

  it('rejects unexpected parameters outright', () => {
    const result = validateAction('ISOLATE_ENDPOINT', { command: 'rm -rf /' } as any);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toMatch(/Unexpected parameter 'command'/);
  });

  it('accepts an action that takes no parameters', () => {
    expect(validateAction('ISOLATE_ENDPOINT', {}).valid).toBe(true);
  });
});

describe('automation ceilings', () => {
  it('refuses to run a fleet-wide hash block automatically', () => {
    const result = validateAction('BLOCK_HASH', { sha256: 'a'.repeat(64) }, 'automatic_low_impact');
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toMatch(/ceiling is 'recommend_only'/);
  });

  it('refuses to automate endpoint isolation', () => {
    expect(validateAction('ISOLATE_ENDPOINT', {}, 'pre_authorized').valid).toBe(false);
  });

  it('permits automating a low-impact firewall enable', () => {
    expect(validateAction('ENABLE_FIREWALL', {}, 'automatic_low_impact').valid).toBe(true);
  });

  it('lets break-glass exceed the ceiling — that is what it is for', () => {
    expect(validateAction('ISOLATE_ENDPOINT', {}, 'break_glass').valid).toBe(true);
  });
});

describe('declared risk properties', () => {
  it('marks process termination and encryption as irreversible', () => {
    expect(ACTION_CATALOGUE.TERMINATE_PROCESS.reversible).toBe(false);
    expect(ACTION_CATALOGUE.ENABLE_ENCRYPTION.reversible).toBe(false);
  });

  it('marks hash blocking as fleet-wide', () => {
    expect(ACTION_CATALOGUE.BLOCK_HASH.blastRadius).toBe('fleet');
  });

  it('states user impact for every action', () => {
    for (const spec of Object.values(ACTION_CATALOGUE)) {
      expect(spec.userImpact.length).toBeGreaterThan(20);
    }
  });

  it('caps fleet-scoped actions at recommend_only', () => {
    for (const spec of Object.values(ACTION_CATALOGUE)) {
      if (spec.blastRadius === 'fleet') expect(spec.maxAutomationLevel).toBe('recommend_only');
    }
  });
});

describe('isKnownAction', () => {
  it('narrows correctly', () => {
    expect(isKnownAction('ISOLATE_ENDPOINT')).toBe(true);
    expect(isKnownAction('RUN_COMMAND')).toBe(false);
  });
});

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
      // Agent operations (approved 9 Dec 2026)
      'COLLECT_ARTEFACT', 'INSTALL_PATCHES', 'INSTALL_SOFTWARE', 'UNINSTALL_SOFTWARE',
      // Configuration enforcement (decision 14, batch F3)
      'APPLY_CONFIG_BASELINE',
      // Device control (decision 14 F1)
      'ALLOW_DEVICE_TEMPORARILY',
      // BitLocker (decision 17)
      'ENABLE_BITLOCKER',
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
      expect(['mdm_delegate', 'edr_delegate', 'network_delegate', 'policy_enforce', 'internal', 'agent_operation', 'recommend'])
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

describe('agent operations (software, patches, artefact collection)', () => {
  const OPS = ['INSTALL_SOFTWARE', 'UNINSTALL_SOFTWARE', 'INSTALL_PATCHES', 'COLLECT_ARTEFACT'] as const;

  it('are exactly the agent_operation actions, device-scoped, irreversible, response:execute, one-click at most', () => {
    const ops = Object.values(ACTION_CATALOGUE).filter((a) => a.mode === 'agent_operation' && a.type !== 'ALLOW_DEVICE_TEMPORARILY').map((a) => a.type).sort();
    // Batch F3 adds APPLY_CONFIG_BASELINE (reversible through REVERT_CONFIG; checked below).
    expect(ops).toEqual([...OPS, 'APPLY_CONFIG_BASELINE', 'ENABLE_BITLOCKER'].sort());
    expect(ACTION_CATALOGUE.APPLY_CONFIG_BASELINE).toMatchObject({
      mode: 'agent_operation', capability: 'response:execute', blastRadius: 'device', maxAutomationLevel: 'one_click_approve', reversible: true,
    });
    expect(validateAction('APPLY_CONFIG_BASELINE', { items: 'win.account_policy.lockout=enforce_once,threshold:10' }).valid).toBe(true);
    expect(validateAction('APPLY_CONFIG_BASELINE', { items: 'x=enforce_once,path:/etc/shadow' }).valid).toBe(false);
    expect(validateAction('APPLY_CONFIG_BASELINE', { items: 'x=enforce_once', command: 'reg add' }).valid).toBe(false);
    for (const t of OPS) {
      expect(ACTION_CATALOGUE[t]).toMatchObject({
        type: t, mode: 'agent_operation', capability: 'response:execute', blastRadius: 'device',
        maxAutomationLevel: 'one_click_approve', reversible: false,
      });
    }
  });

  it('take catalogue ids only, under the agent catalogue parameter names', () => {
    expect(ACTION_CATALOGUE.INSTALL_SOFTWARE.parameters.map((p) => [p.name, p.type, p.required])).toEqual([['softwareId', 'catalog_id', true]]);
    expect(ACTION_CATALOGUE.UNINSTALL_SOFTWARE.parameters.map((p) => [p.name, p.type, p.required])).toEqual([['softwareId', 'catalog_id', true]]);
    expect(ACTION_CATALOGUE.INSTALL_PATCHES.parameters.map((p) => [p.name, p.type, p.required])).toEqual([['patchIds', 'catalog_id_list', true]]);
    expect(ACTION_CATALOGUE.COLLECT_ARTEFACT.parameters.map((p) => [p.name, p.type, p.required])).toEqual([['artefactId', 'catalog_id', true]]);
  });

  it('accept well-formed catalogue ids', () => {
    expect(validateAction('INSTALL_SOFTWARE', { softwareId: '7zip.7zip-24.08' }).valid).toBe(true);
    expect(validateAction('UNINSTALL_SOFTWARE', { softwareId: 'vlc' }).valid).toBe(true);
    expect(validateAction('INSTALL_PATCHES', { patchIds: 'kb5034441,kb5034122' }).valid).toBe(true);
    expect(validateAction('COLLECT_ARTEFACT', { artefactId: 'windows.prefetch' }).valid).toBe(true);
  });

  it.each([
    ['INSTALL_SOFTWARE', { softwareId: 'https://evil.example/x.msi' }, /not a valid catalog_id/],
    ['INSTALL_SOFTWARE', { softwareId: 'C:\\temp\\x.msi' }, /not a valid catalog_id/],
    ['INSTALL_SOFTWARE', { softwareId: '7zip; rm -rf /' }, /not a valid catalog_id/],
    ['INSTALL_SOFTWARE', { softwareId: 'Upper' }, /not a valid catalog_id/],
    ['INSTALL_SOFTWARE', {}, /Missing required parameter 'softwareId'/],
    ['INSTALL_SOFTWARE', { softwareId: 'vlc', command: 'msiexec /i x' }, /Unexpected parameter 'command'/],
    ['INSTALL_PATCHES', { patchIds: 'kb1,,kb2' }, /not a valid catalog_id_list/],
    ['INSTALL_PATCHES', { patchIds: 'kb1, kb2' }, /not a valid catalog_id_list/],
    ['INSTALL_PATCHES', { patchIds: ['kb1', 'kb2'] }, /must be a string/],
    ['COLLECT_ARTEFACT', { artefactId: '/etc/shadow' }, /not a valid catalog_id/],
    ['COLLECT_ARTEFACT', { artefactId: 'x'.repeat(129) }, /not a valid catalog_id/],
  ])('%s refuses %j', (type, params, re) => {
    const result = validateAction(type as string, params as any);
    expect(result.valid).toBe(false);
    expect(result.errors.join(' ')).toMatch(re as RegExp);
  });

  it('may never be pre-authorised or automatic', () => {
    for (const t of OPS) {
      const params = t === 'INSTALL_PATCHES' ? { patchIds: 'kb1' } : t === 'COLLECT_ARTEFACT' ? { artefactId: 'a' } : { softwareId: 'a' };
      expect(validateAction(t, params, 'one_click_approve').valid).toBe(true);
      expect(validateAction(t, params, 'pre_authorized').valid).toBe(false);
      expect(validateAction(t, params, 'automatic_low_impact').errors[0]).toMatch(/ceiling is 'one_click_approve'/);
    }
  });
});

describe('ALLOW_DEVICE_TEMPORARILY (device control, decision 14 F1)', () => {
  it('is a device-scoped, reversible agent operation that needs one-click approval at most', () => {
    expect(ACTION_CATALOGUE.ALLOW_DEVICE_TEMPORARILY).toMatchObject({
      mode: 'agent_operation', capability: 'response:execute', blastRadius: 'device', maxAutomationLevel: 'one_click_approve', reversible: true,
    });
    expect(ACTION_CATALOGUE.ALLOW_DEVICE_TEMPORARILY.parameters.map((p) => [p.name, p.type, p.required]))
      .toEqual([['device', 'usb_device_id', true], ['expiresAt', 'unix_time', true]]);
  });
  it.each([
    [{ device: '0781:5581:4C530001', expiresAt: '1765195200' }, true],
    [{ device: '0781:5581', expiresAt: '1765195200' }, true],
    [{ device: '0781:55AB', expiresAt: '1765195200' }, false],
    [{ device: '0781:5581', expiresAt: '1765195200000' }, false],
    [{ device: '0781:5581', expiresAt: 1765195200 }, false],
    [{ device: '0781:5581' }, false],
    [{ device: '0781:5581', expiresAt: '1765195200', host: 'x' }, false],
  ])('%j -> %s', (params, ok) => {
    expect(validateAction('ALLOW_DEVICE_TEMPORARILY', params as any).valid).toBe(ok);
  });
  it('may never be pre-authorised', () => {
    expect(validateAction('ALLOW_DEVICE_TEMPORARILY', { device: '0781:5581', expiresAt: '1765195200' }, 'pre_authorized').valid).toBe(false);
  });
});

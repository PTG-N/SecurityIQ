import { existsSync, readFileSync } from 'fs';
import { dirname, join } from 'path';
import { ACTION_CATALOGUE } from '../../response/action-catalogue';
import {
  AGENT_COMMAND_CATALOGUE, AGENT_CONDITIONALLY_GATED, AGENT_GATED_OPERATIONS, AGENT_RESPONSE_ACTIONS, GATED_OPERATION_MODULE,
  HIGH_IMPACT_REMEDIATIONS, LONG_RUNNING_DEADLINE_SECONDS, commandNeedsApproval, formatConfigItems, parseConfigItems,
  ROLLOUT_ONLY_COMMANDS, APP_CONTROL_MODES, ASSIST_ONLY_COMMANDS, AGENTCTL_ONLY_COMMANDS, SAFE_MODE_STATES, SCAN_DEVICE_SCOPES, checkDisplayText, toAgentParams, validateAgentParams,
} from './catalogue';
import { parseGoCatalogue, parseGoParamRegexes } from './go-sync';
import {
  AGENTCTL_COMMAND_TYPES, APPCTL_COMMAND_TYPES, ALL_AGENT_COMMAND_TYPES_APPCTL, ALL_AGENT_COMMAND_TYPES_BITLOCKER, BITLOCKER_COMMAND_TYPES, ALL_AGENT_COMMAND_TYPES, ALL_AGENT_COMMAND_TYPES_AGENTCTL, ALL_AGENT_COMMAND_TYPES_D2, ALL_AGENT_COMMAND_TYPES_DLP, ALL_AGENT_COMMAND_TYPES_ITOPS, ALL_RESPONSE_ACTION_TYPES_D2,
  ASSIST_COMMAND_TYPES, DLP_COMMAND_TYPES, FIREWALL_COMMAND_TYPES, ITOPS_COMMAND_TYPES, SCAN_DEVICE_COMMAND_TYPES, checkValues,
} from './check-values';

function repoFile(rel: string): string | null {
  let dir = __dirname;
  for (let i = 0; i < 10; i++) {
    if (existsSync(join(dir, 'proto')) && existsSync(join(dir, 'agent'))) return join(dir, rel);
    dir = dirname(dir);
  }
  return null;
}

/**
 * Drift test: the TS catalogue must equal command.go's, the mirror of Go's
 * TestServerEDRActionsAreInAgentCatalogue. A drift means the server signs
 * commands the agent rejects, or validates params the agent reads differently.
 */
describe('agent command catalogue matches command.go', () => {
  const path = repoFile('agent/securityiq-agent/internal/command/command.go');
  const src = path && existsSync(path) ? readFileSync(path, 'utf8') : null;
  const maybe = src ? it : it.skip;

  maybe('has the same types, params, approval and reversal rules', () => {
    const byType = (a: { type: string }, b: { type: string }) => a.type.localeCompare(b.type);
    const go = parseGoCatalogue(src as string).sort(byType).map((s) => ({ ...s, reversedBy: s.reversedBy }));
    const ts = Object.values(AGENT_COMMAND_CATALOGUE).sort(byType).map((s) => ({ ...s, reversedBy: s.reversedBy }));
    expect(go.length).toBeGreaterThan(10);
    expect(ts).toEqual(go);
  });

  maybe('uses the same parameter regexes', () => {
    const re = parseGoParamRegexes(src as string);
    expect(re.sha256Re).toBe('^[0-9a-f]{64}$');
    expect(re.catalogIDRe).toBe('^[a-z0-9][a-z0-9._-]{0,127}$');
    expect(re.procNameRe).toBe('^[^/\\\\:*?"<>|\\x00-\\x1f]{1,255}$');
    expect(re.usbDeviceRe).toBe('^[0-9a-f]{4}:[0-9a-f]{4}(:[A-Za-z0-9._-]{1,64})?$');
    expect(re.principalRe).toBe('^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}$');
  });
});

describe('response actions handed to the agent', () => {
  it('are edr_delegate in the server catalogue, need approval, and declare the same params', () => {
    // The agent may take extra OPTIONAL params the server catalogue does not
    // list (expiresAt on BLOCK_HASH/BLOCK_PROCESS, decision 1); every server
    // param must exist on the agent with the same required flag.
    for (const type of AGENT_RESPONSE_ACTIONS) {
      const server = (ACTION_CATALOGUE as any)[type];
      expect(server.mode).toBe('edr_delegate');
      expect(AGENT_COMMAND_CATALOGUE[type].needsApproval).toBe(true);
      const agent = new Map(AGENT_COMMAND_CATALOGUE[type].params.map((p) => [p.name, p.required]));
      for (const sp of server.parameters) expect([sp.name, agent.get(sp.name)]).toEqual([sp.name, sp.required]);
      const serverNames = new Set(server.parameters.map((sp: any) => sp.name));
      for (const [name, required] of agent) if (!serverNames.has(name)) expect([type, name, required]).toEqual([type, name, false]);
    }
  });

  it('cover every edr_delegate action in the server catalogue', () => {
    const edr = Object.values(ACTION_CATALOGUE).filter((a) => a.mode === 'edr_delegate').map((a) => a.type).sort();
    expect([...AGENT_RESPONSE_ACTIONS].sort()).toEqual(edr);
  });
});

/**
 * Drift test for the agent operations: the server's agent_operation entries
 * and the gated operations of command.go must be the same set, with the SAME
 * parameters (name, required, catalogue kind). A drift would let the gates
 * approve parameters the agent rejects, or the reverse.
 */
describe('agent operations in the server catalogue', () => {
  it('are exactly the gated operations', () => {
    const ops = Object.values(ACTION_CATALOGUE).filter((a) => a.mode === 'agent_operation').map((a) => a.type).sort();
    expect([...AGENT_GATED_OPERATIONS].sort()).toEqual(ops);
    for (const t of AGENT_GATED_OPERATIONS) expect(AGENT_RESPONSE_ACTIONS).not.toContain(t);
  });

  it('declare the agent parameters exactly: same names, required flags and catalogue kinds', () => {
    for (const type of AGENT_GATED_OPERATIONS) {
      const server = (ACTION_CATALOGUE as any)[type];
      const agent = AGENT_COMMAND_CATALOGUE[type];
      // APPLY_CONFIG_BASELINE: approval depends on its items (commandNeedsApproval).
      expect(agent.needsApproval || AGENT_CONDITIONALLY_GATED.includes(type)).toBe(true);
      expect(server.reversible).toBe(agent.reversible);
      expect(server.parameters.map((p: any) => [p.name, p.type, p.required]))
        .toEqual(agent.params.map((p) => [p.name, p.kind, p.required]));
    }
  });

  it('name the agent module that must be healthy for each', () => {
    expect(Object.keys(GATED_OPERATION_MODULE).sort()).toEqual([...AGENT_GATED_OPERATIONS].sort());
    expect(GATED_OPERATION_MODULE).toEqual({
      INSTALL_SOFTWARE: 'software', UNINSTALL_SOFTWARE: 'software', INSTALL_PATCHES: 'patch', COLLECT_ARTEFACT: 'collect',
      ALLOW_DEVICE_TEMPORARILY: 'devicecontrol',
      APPLY_CONFIG_BASELINE: 'config',
      ENABLE_BITLOCKER: 'bitlocker',
    });
  });
});

describe('DNS filter commands (decision 14)', () => {
  it('take no parameters and no approval, and are not response actions', () => {
    for (const t of ['APPLY_DNS_FILTER', 'REMOVE_DNS_FILTER'] as const) {
      expect(AGENT_COMMAND_CATALOGUE[t].needsApproval).toBe(false);
      expect(AGENT_COMMAND_CATALOGUE[t].params).toEqual([]);
      expect(AGENT_RESPONSE_ACTIONS).not.toContain(t);
      expect(AGENT_GATED_OPERATIONS).not.toContain(t);
      expect(validateAgentParams(t, {})).toEqual([]);
      expect(validateAgentParams(t, { listen: '1.2.3.4:53' })).toEqual(['undeclared parameter "listen"']);
    }
    expect(AGENT_COMMAND_CATALOGUE.APPLY_DNS_FILTER.reversedBy).toBe('REMOVE_DNS_FILTER');
  });
});

describe('device control commands (decision 14 F1)', () => {
  it('APPLY names a section hash, break glass and revoke need no approval, the exception is gated', () => {
    expect(AGENT_COMMAND_CATALOGUE.APPLY_DEVICE_CONTROL.needsApproval).toBe(false);
    expect(validateAgentParams('APPLY_DEVICE_CONTROL', { policySha256: 'ab'.repeat(32) })).toEqual([]);
    expect(validateAgentParams('APPLY_DEVICE_CONTROL', { policySha256: 'AB'.repeat(32) })).toHaveLength(1);
    expect(AGENT_COMMAND_CATALOGUE.REMOVE_DEVICE_CONTROL.needsApproval).toBe(false);
    expect(AGENT_COMMAND_CATALOGUE.REVOKE_DEVICE_EXCEPTION.needsApproval).toBe(false);
    expect(AGENT_COMMAND_CATALOGUE.ALLOW_DEVICE_TEMPORARILY.needsApproval).toBe(true);
    expect(AGENT_GATED_OPERATIONS).toContain('ALLOW_DEVICE_TEMPORARILY');
    expect(AGENT_RESPONSE_ACTIONS).not.toContain('ALLOW_DEVICE_TEMPORARILY');
    expect(LONG_RUNNING_DEADLINE_SECONDS.APPLY_DEVICE_CONTROL).toBe(3600);
  });
  it.each([
    ['0781:5581', true], ['0781:5581:4C530001', true], ['0781:55AB', false], ['0781:5581:a b', false], ['0781:5581:', false],
  ])('usb_device_id %s -> %s', (device, ok) => {
    expect(validateAgentParams('REVOKE_DEVICE_EXCEPTION', { device }).length === 0).toBe(ok);
  });
  it('the exception needs both its parameters and nothing else', () => {
    expect(validateAgentParams('ALLOW_DEVICE_TEMPORARILY', { device: '0781:5581', expiresAt: '1765195200' })).toEqual([]);
    expect(validateAgentParams('ALLOW_DEVICE_TEMPORARILY', { device: '0781:5581' })).toEqual(['missing parameter "expiresAt"']);
    expect(validateAgentParams('ALLOW_DEVICE_TEMPORARILY', { device: '0781:5581', expiresAt: '1765195200', host: 'x' }))
      .toEqual(['undeclared parameter "host"']);
  });
});

describe('configuration enforcement commands (batch F3)', () => {
  const goSrc = (rel: string) => { const p = repoFile(rel); return p && existsSync(p) ? readFileSync(p, 'utf8') : null; };

  it('validate config_items exactly like command.ParseConfigItems', () => {
    expect(validateAgentParams('APPLY_CONFIG_BASELINE', { items: 'linux.sysctl.send_redirects=enforce_continuous' })).toEqual([]);
    expect(validateAgentParams('APPLY_CONFIG_BASELINE', {
      items: 'win.screen_lock.timeout=enforce_once,seconds:600;win.bitlocker.status=audit', baselineId: 'corp-baseline', baselineVersion: '3' })).toEqual([]);
    for (const bad of ['', 'x=enforce', 'Upper=audit', 'a=audit;a=audit', 'a=audit,seconds:-1', 'a=audit,path:/etc/shadow',
      'a=audit,x:1;rm -rf /', 'a=audit,s:1,s:2', 'a=audit;', 'a=audit,cmd:1234567890', 'a=audit;'.repeat(70) + 'b=audit']) {
      expect([bad, validateAgentParams('APPLY_CONFIG_BASELINE', { items: bad }).length > 0]).toEqual([bad, true]);
    }
    expect(validateAgentParams('APPLY_CONFIG_BASELINE', { items: 'a=audit', script: 'x' })).toEqual(['undeclared parameter "script"']);
    expect(validateAgentParams('REVERT_CONFIG', {})).toEqual([]);
    expect(validateAgentParams('REVERT_CONFIG', { remediationIds: 'linux.sysctl.send_redirects' })).toEqual([]);
  });

  it('format items canonically (sorted ids and parameter names) and parse them back', () => {
    const s = formatConfigItems([{ id: 'win.z', mode: 'audit', params: {} }, { id: 'win.a', mode: 'enforce_once', params: { b: 2, a: 1 } }]);
    expect(s).toBe('win.a=enforce_once,a:1,b:2;win.z=audit');
    expect(parseConfigItems(s)).toEqual([{ id: 'win.a', mode: 'enforce_once', params: { a: 1, b: 2 } }, { id: 'win.z', mode: 'audit', params: {} }]);
  });

  it('need approval only when a high-impact item is enforced', () => {
    expect(commandNeedsApproval('APPLY_CONFIG_BASELINE', { items: 'linux.sysctl.send_redirects=enforce_once' })).toBe(false);
    expect(commandNeedsApproval('APPLY_CONFIG_BASELINE', { items: 'win.account_policy.lockout=audit' })).toBe(false);
    expect(commandNeedsApproval('APPLY_CONFIG_BASELINE', { items: 'win.account_policy.lockout=enforce_once,threshold:10' })).toBe(true);
    expect(commandNeedsApproval('APPLY_CONFIG_BASELINE', { items: 'not valid' })).toBe(true);
    expect(commandNeedsApproval('REVERT_CONFIG', {})).toBe(false);
    expect(commandNeedsApproval('ISOLATE_ENDPOINT', {})).toBe(true);
  });

  it('list the same high-impact remediations as the agent catalogue', () => {
    const src = goSrc('agent/securityiq-agent/internal/modules/config/catalogue.go');
    if (!src) return; // the module lands in a later commit of the same batch
    const ids = [...src.matchAll(/ID:\s*"([^"]+)"[^\n]*Impact:\s*High/g)].map((m) => m[1]).sort();
    expect(ids).toEqual([...HIGH_IMPACT_REMEDIATIONS].sort());
  });

  it('are not operator commands or response actions', () => {
    for (const t of ['APPLY_CONFIG_BASELINE', 'REVERT_CONFIG'] as const) expect(AGENT_RESPONSE_ACTIONS).not.toContain(t);
    expect(AGENT_COMMAND_CATALOGUE.APPLY_CONFIG_BASELINE.reversedBy).toBe('REVERT_CONFIG');
  });
});

describe('host firewall commands (decision 14, batch F2)', () => {
  it('APPLY_FIREWALL_POLICY takes exactly the section hash; neither needs approval or is a response action', () => {
    expect(AGENT_COMMAND_CATALOGUE.APPLY_FIREWALL_POLICY.params).toEqual([{ name: 'policySha256', kind: 'sha256', required: true },
      { name: 'guardOverride', kind: 'catalog_id', required: false }]);
    expect(AGENT_COMMAND_CATALOGUE.REMOVE_FIREWALL_POLICY.params).toEqual([]);
    for (const t of ['APPLY_FIREWALL_POLICY', 'REMOVE_FIREWALL_POLICY'] as const) {
      expect(AGENT_COMMAND_CATALOGUE[t].needsApproval).toBe(false);
      expect(AGENT_RESPONSE_ACTIONS).not.toContain(t);
      expect(AGENT_GATED_OPERATIONS).not.toContain(t);
      expect(ROLLOUT_ONLY_COMMANDS).toContain(t);
    }
    expect(validateAgentParams('APPLY_FIREWALL_POLICY', { policySha256: 'ab'.repeat(32) })).toEqual([]);
    expect(validateAgentParams('APPLY_FIREWALL_POLICY', {})).toEqual(['missing parameter "policySha256"']);
    expect(validateAgentParams('APPLY_FIREWALL_POLICY', { policySha256: 'AB'.repeat(32) }).length).toBe(1);
    expect(validateAgentParams('APPLY_FIREWALL_POLICY', { policySha256: 'ab'.repeat(32), rules: '[]' }))
      .toEqual(['undeclared parameter "rules"']);
    expect(AGENT_COMMAND_CATALOGUE.APPLY_FIREWALL_POLICY.reversedBy).toBe('REMOVE_FIREWALL_POLICY');
  });

  it('the migration widens the CHECK from its current values (parallel lanes keep theirs)', () => {
    const def = "CHECK ((type = ANY (ARRAY['TERMINATE_PROCESS'::text, 'APPLY_DNS_FILTER'::text, 'SOME_OTHER_LANE'::text])))";
    expect(checkValues(def)).toEqual(['TERMINATE_PROCESS', 'APPLY_DNS_FILTER', 'SOME_OTHER_LANE']);
    expect(checkValues("CHECK (type IN ('A_B', 'C'))")).toEqual(['A_B', 'C']);
    expect(FIREWALL_COMMAND_TYPES).toEqual(['APPLY_FIREWALL_POLICY', 'REMOVE_FIREWALL_POLICY']);
    // 1736064000000 listed every type known then; 1736099000000 (agentctl) lists every catalogue type.
    expect(ALL_AGENT_COMMAND_TYPES).not.toContain('APPLY_DLP_POLICY');
    expect([...ALL_AGENT_COMMAND_TYPES_BITLOCKER].sort()).toEqual(Object.keys(AGENT_COMMAND_CATALOGUE).sort());
  });

  it('DLP commands (decision 15): only the section hash, rollout only', () => {
    expect(DLP_COMMAND_TYPES).toEqual(['APPLY_DLP_POLICY', 'REMOVE_DLP_POLICY']);
    expect(validateAgentParams('APPLY_DLP_POLICY', { policySha256: 'ab'.repeat(32) })).toEqual([]);
    expect(validateAgentParams('APPLY_DLP_POLICY', { policySha256: 'ab'.repeat(32), pattern: '.*' }))
      .toEqual(['undeclared parameter "pattern"']);
    expect(validateAgentParams('REMOVE_DLP_POLICY', {})).toEqual([]);
    expect(AGENT_COMMAND_CATALOGUE.APPLY_DLP_POLICY.needsApproval).toBe(false);
    expect(ROLLOUT_ONLY_COMMANDS).toEqual(expect.arrayContaining(DLP_COMMAND_TYPES));
    // 1736083000000 listed every type known then (remote assistance's included, not DLP's).
    expect(ALL_AGENT_COMMAND_TYPES).not.toContain('START_ASSIST_SESSION');
    expect(ALL_AGENT_COMMAND_TYPES_D2).toEqual(expect.arrayContaining(ASSIST_COMMAND_TYPES));
    expect(ALL_AGENT_COMMAND_TYPES_D2).not.toContain('APPLY_DLP_POLICY');
    // Decision 15: 1736091000000 (detect) adds SCAN_DEVICE, 1736093000000 (itops) ASSESS_PATCHES, 1736095000000 (netdata)
    // the DLP commands; 1736099000000 (agentctl) lists every catalogue type.
    expect([...ALL_AGENT_COMMAND_TYPES_BITLOCKER].sort()).toEqual(Object.keys(AGENT_COMMAND_CATALOGUE).sort());
    expect(ALL_AGENT_COMMAND_TYPES_DLP).toEqual(expect.arrayContaining([...SCAN_DEVICE_COMMAND_TYPES, ...ITOPS_COMMAND_TYPES]));
    expect([...ALL_AGENT_COMMAND_TYPES_D2, ...SCAN_DEVICE_COMMAND_TYPES]).not.toContain('ASSESS_PATCHES');
    expect(ALL_AGENT_COMMAND_TYPES_ITOPS).not.toContain('APPLY_DLP_POLICY');
  });
});

describe('agent control commands (lane agentctl)', () => {
  it('four commands, no approval, agent-guard only; guardOverride optional on protected-asset types', () => {
    expect(AGENTCTL_COMMAND_TYPES).toEqual(AGENTCTL_ONLY_COMMANDS);
    for (const t of AGENTCTL_ONLY_COMMANDS) {
      expect(AGENT_COMMAND_CATALOGUE[t].needsApproval).toBe(false);
      expect(AGENT_RESPONSE_ACTIONS).not.toContain(t);
      expect(AGENT_GATED_OPERATIONS).not.toContain(t);
    }
    expect(validateAgentParams('SET_SAFE_MODE', { state: 'on', reason: 'Investigating INC0012345' })).toEqual([]);
    expect(validateAgentParams('SET_SAFE_MODE', { state: 'on' })).toEqual(['missing parameter "reason"']);
    expect(validateAgentParams('RESET_CIRCUIT_BREAKER', { module: 'all' })).toEqual([]);
    expect(validateAgentParams('ROLLBACK_AGENT_UPDATE', { version: '2026.12.18.1', sha256: 'ab'.repeat(32) })).toEqual([]);
    expect(validateAgentParams('SET_UNINSTALL_CODE', { codeVerifier: 'ab'.repeat(32), generation: 'g1' })).toEqual([]);
    expect(validateAgentParams('SET_UNINSTALL_CODE', { codeVerifier: 'ab'.repeat(32), generation: 'g1', code: 'x' }))
      .toEqual(['undeclared parameter "code"']);
    for (const t of ['TERMINATE_PROCESS', 'BLOCK_PROCESS', 'BLOCK_HASH', 'QUARANTINE_FILE', 'ISOLATE_ENDPOINT', 'APPLY_FIREWALL_POLICY'] as const) {
      expect(AGENT_COMMAND_CATALOGUE[t].params).toContainEqual({ name: 'guardOverride', kind: 'catalog_id', required: false });
    }
    expect([...SAFE_MODE_STATES]).toEqual(['on', 'off']);
  });
});

describe('App Control commands (decision 17, SME EPP-01)', () => {
  it('APPLY binds the section hash and the mode; neither needs approval; rollout only; enforce gated by guardOverride', () => {
    expect(APPCTL_COMMAND_TYPES).toEqual(['APPLY_APP_CONTROL_POLICY', 'REMOVE_APP_CONTROL_POLICY']);
    const sha = 'ab'.repeat(32);
    expect(validateAgentParams('APPLY_APP_CONTROL_POLICY', { policySha256: sha, mode: 'audit' })).toEqual([]);
    expect(validateAgentParams('APPLY_APP_CONTROL_POLICY', { policySha256: sha, mode: 'enforce', guardOverride: 'o1' })).toEqual([]);
    expect(validateAgentParams('APPLY_APP_CONTROL_POLICY', { policySha256: sha })).toEqual(['missing parameter "mode"']);
    expect(validateAgentParams('APPLY_APP_CONTROL_POLICY', { policySha256: sha, mode: 'block' }))
      .toEqual(['parameter "mode": must be one of audit, enforce']);
    expect(validateAgentParams('APPLY_APP_CONTROL_POLICY', { policySha256: sha, mode: 'audit', xml: '<SiPolicy/>' }))
      .toEqual(['undeclared parameter "xml"']);
    expect(validateAgentParams('REMOVE_APP_CONTROL_POLICY', {})).toEqual([]);
    for (const t of APPCTL_COMMAND_TYPES as ('APPLY_APP_CONTROL_POLICY' | 'REMOVE_APP_CONTROL_POLICY')[]) {
      expect(AGENT_COMMAND_CATALOGUE[t].needsApproval).toBe(false);
      expect(AGENT_RESPONSE_ACTIONS).not.toContain(t);
      expect(AGENT_GATED_OPERATIONS).not.toContain(t);
      expect(ROLLOUT_ONLY_COMMANDS).toContain(t);
    }
    expect([...APP_CONTROL_MODES]).toEqual(['audit', 'enforce']);
    expect(AGENT_COMMAND_CATALOGUE.APPLY_APP_CONTROL_POLICY.reversedBy).toBe('REMOVE_APP_CONTROL_POLICY');
    expect(ALL_AGENT_COMMAND_TYPES_AGENTCTL).not.toContain('APPLY_APP_CONTROL_POLICY');
  });
});

describe('remote assistance commands (decision 14 D2)', () => {
  const start = { sessionId: '5f0c8e7a-1b2c-4d3e-8f90-123456789abc', relayId: 'gw-pilot', technician: 'pilot-admin@securityiq.dev',
    reason: 'Outlook crashes on start', endsAt: '1765195200' };
  it('START binds session, relay, technician, reason and end; neither needs approval; only the assist service issues them', () => {
    expect(validateAgentParams('START_ASSIST_SESSION', start)).toEqual([]);
    expect(validateAgentParams('START_ASSIST_SESSION', { ...start, ticket: 'INC0012345' })).toEqual([]);
    expect(validateAgentParams('START_ASSIST_SESSION', { ...start, mode: 'control' })).toEqual(['undeclared parameter "mode"']);
    expect(AGENT_COMMAND_CATALOGUE.START_ASSIST_SESSION.needsApproval).toBe(false);
    expect(AGENT_COMMAND_CATALOGUE.END_ASSIST_SESSION.needsApproval).toBe(false);
    expect(AGENT_COMMAND_CATALOGUE.START_ASSIST_SESSION.reversedBy).toBe('END_ASSIST_SESSION');
    expect(ASSIST_ONLY_COMMANDS).toEqual(ASSIST_COMMAND_TYPES);
    expect(LONG_RUNNING_DEADLINE_SECONDS.START_ASSIST_SESSION).toBe(5 * 3600);
    expect(ALL_RESPONSE_ACTION_TYPES_D2).toEqual(expect.arrayContaining(ASSIST_COMMAND_TYPES));
  });
  it.each([
    ['pilot-admin@securityiq.dev', true], ['admin', false], ['a b@corp', false], ['a@corp<x>', false],
  ])('principal %s -> %s', (technician, ok) => {
    expect(validateAgentParams('START_ASSIST_SESSION', { ...start, technician }).length === 0).toBe(ok);
  });
  it.each([
    ['Printer queue stuck: user cannot print (2nd floor)', true], ['Café, Zürich – Ticket #42', true], ['x'.repeat(200), true],
    ['', false], ['   ', false], ['line\nbreak', false], ['rtl \u202e override', false], ['zero\u200bwidth', false], ['a<b>', false],
    ['x'.repeat(201), false],
  ])('display_text %j -> %s', (reason, ok) => {
    expect(checkDisplayText(reason) === null).toBe(ok);
    // 1736064000000 listed every type known then; 1736093000000 (itops) every type known then,
    // 1736095000000 (DLP) every type known then, and 1736099000000 (agentctl) every catalogue type.
    expect(ALL_AGENT_COMMAND_TYPES).not.toContain('ASSESS_PATCHES');
    expect([...ALL_AGENT_COMMAND_TYPES_ITOPS, ...DLP_COMMAND_TYPES, ...AGENTCTL_COMMAND_TYPES, ...APPCTL_COMMAND_TYPES, ...BITLOCKER_COMMAND_TYPES].sort()).toEqual(Object.keys(AGENT_COMMAND_CATALOGUE).sort());
  });
});

describe('ASSESS_PATCHES (decision 15, itops)', () => {
  it('is read-only: no parameter, no approval, not a gated operation, long-running with a 1-hour deadline', () => {
    expect(AGENT_COMMAND_CATALOGUE.ASSESS_PATCHES).toEqual({ type: 'ASSESS_PATCHES', needsApproval: false, reversible: false, params: [] });
    expect(validateAgentParams('ASSESS_PATCHES', {})).toEqual([]);
    expect(validateAgentParams('ASSESS_PATCHES', { patchIds: 'kb5032190' })).toEqual(['undeclared parameter "patchIds"']);
    expect(commandNeedsApproval('ASSESS_PATCHES', {})).toBe(false);
    expect(AGENT_GATED_OPERATIONS).not.toContain('ASSESS_PATCHES');
    expect(LONG_RUNNING_DEADLINE_SECONDS.ASSESS_PATCHES).toBe(3600);
    expect(ITOPS_COMMAND_TYPES).toEqual(['ASSESS_PATCHES']);
  });
});

describe('parameter validation mirrors the agent', () => {
  it('accepts well-formed params', () => {
    expect(validateAgentParams('QUARANTINE_FILE', { path: 'C:\\Users\\x\\évil.exe', sha256: 'ab'.repeat(32) })).toEqual([]);
    expect(validateAgentParams('QUARANTINE_FILE', { path: '/tmp/evil' })).toEqual([]);
    expect(validateAgentParams('TERMINATE_PROCESS', { pid: '4242', processName: 'evil.exe' })).toEqual([]);
    expect(validateAgentParams('ISOLATE_ENDPOINT', {})).toEqual([]);
    expect(validateAgentParams('INSTALL_PATCHES', { patchIds: 'kb1,kb2' })).toEqual([]);
    expect(validateAgentParams('BLOCK_HASH', { sha256: 'ab'.repeat(32), expiresAt: '1765195200' })).toEqual([]);
    expect(validateAgentParams('BLOCK_PROCESS', { processName: 'evil.exe', expiresAt: '9999999999' })).toEqual([]);
    expect(validateAgentParams('INSTALL_SOFTWARE', { softwareId: '7zip.7zip-24.08' })).toEqual([]);
    expect(validateAgentParams('UNINSTALL_SOFTWARE', { softwareId: 'vlc' })).toEqual([]);
  });

  it('software commands are gated operations: approval needed, agent_operation, not edr_delegate', () => {
    for (const t of ['INSTALL_SOFTWARE', 'UNINSTALL_SOFTWARE'] as const) {
      expect(AGENT_COMMAND_CATALOGUE[t].needsApproval).toBe(true);
      expect(AGENT_GATED_OPERATIONS).toContain(t);
      expect(AGENT_RESPONSE_ACTIONS).not.toContain(t);
      expect((ACTION_CATALOGUE as any)[t].mode).toBe('agent_operation');
      expect(LONG_RUNNING_DEADLINE_SECONDS[t]).toBe(86400);
    }
    expect(LONG_RUNNING_DEADLINE_SECONDS.INSTALL_PATCHES).toBe(86400);
  });

  it('COLLECT_ARTEFACT is long-running with a 2-hour deadline, taken by the collect module', () => {
    expect(LONG_RUNNING_DEADLINE_SECONDS.COLLECT_ARTEFACT).toBe(2 * 3600);
    expect(GATED_OPERATION_MODULE.COLLECT_ARTEFACT).toBe('collect');
    expect(AGENT_GATED_OPERATIONS).toContain('COLLECT_ARTEFACT');
    // Every long-running deadline fits the agent_command_deadline_ck CHECK (24 h).
    for (const s of Object.values(LONG_RUNNING_DEADLINE_SECONDS)) expect(s!).toBeLessThanOrEqual(86400);
    // Short-lived types are not listed.
    expect(LONG_RUNNING_DEADLINE_SECONDS.ISOLATE_ENDPOINT).toBeUndefined();
    expect(LONG_RUNNING_DEADLINE_SECONDS.SCAN_PATH).toBeUndefined();
  });

  it.each([
    ['RUN_COMMAND', {}, /unknown command type/],
    ['ISOLATE_ENDPOINT', { script: 'rm -rf /' }, /undeclared parameter "script"/],
    ['TERMINATE_PROCESS', { processName: 'x.exe' }, /missing parameter "pid"/],
    ['TERMINATE_PROCESS', { pid: '4', processName: 'x.exe' }, /user-space/],
    ['TERMINATE_PROCESS', { pid: '12; rm', processName: 'x.exe' }, /user-space/],
    ['TERMINATE_PROCESS', { pid: '100', processName: 'C:\\x.exe' }, /bare executable/],
    ['QUARANTINE_FILE', { path: 'relative.exe' }, /absolute path/],
    ['QUARANTINE_FILE', { path: '/tmp/../etc/shadow' }, /'\.\.'/],
    ['QUARANTINE_FILE', { path: '/tmp/x\nrm' }, /forbidden character/],
    // SR-04: UNC, device and namespace paths never reach an agent.
    ['QUARANTINE_FILE', { path: '\\\\attacker\\share\\x.exe' }, /network \(UNC\)/],
    ['QUARANTINE_FILE', { path: '//attacker/share/x' }, /network \(UNC\)/],
    ['QUARANTINE_FILE', { path: '\\\\?\\UNC\\attacker\\share' }, /network \(UNC\)/],
    ['QUARANTINE_FILE', { path: '\\\\.\\PhysicalDrive0' }, /network \(UNC\)/],
    ['QUARANTINE_FILE', { path: '\\??\\C:\\x' }, /network \(UNC\)/],
    ['SCAN_PATH', { path: '\\\\srv\\share' }, /network \(UNC\)/],
    ['SCAN_PATH', { path: 'C:x' }, /absolute path/],
    ['SCAN_PATH', { path: '\\Windows\\x' }, /absolute path/],
    ['SCAN_PATH', { path: 'C:\\a\\..' }, /'\.\.'/],
    ['QUARANTINE_FILE', { path: 'C:\\Users\\a\\evil.exe:Zone.Identifier' }, /forbidden character/],
    ['BLOCK_HASH', { sha256: 'AB'.repeat(32) }, /lowercase hex/],
    ['RUN_APPROVED_QUERY', { queryId: 'SELECT * FROM users' }, /catalogue id/],
    ['INSTALL_PATCHES', { patchIds: 'kb1,,kb2' }, /catalogue id/],
    ['BLOCK_HASH', { sha256: 'ab'.repeat(32), expiresAt: '1765195200000' }, /Unix time in seconds/],
    ['BLOCK_HASH', { sha256: 'ab'.repeat(32), expiresAt: '999999999' }, /Unix time in seconds/],
    ['BLOCK_HASH', { sha256: 'ab'.repeat(32), expiresAt: '2026-12-09' }, /Unix time in seconds/],
    ['BLOCK_PROCESS', { processName: 'x.exe', expiresAt: '10000000000' }, /Unix time in seconds/],
    ['QUARANTINE_FILE', { path: '/tmp/x', expiresAt: '1765195200' }, /undeclared parameter "expiresAt"/],
    ['INSTALL_SOFTWARE', {}, /missing parameter "softwareId"/],
    ['INSTALL_SOFTWARE', { softwareId: 'https://evil.example/x.msi' }, /catalogue id/],
    ['INSTALL_SOFTWARE', { softwareId: 'x', commandLine: '/quiet' }, /undeclared parameter "commandLine"/],
    ['UNINSTALL_SOFTWARE', { softwareId: 'C:\\x.msi' }, /catalogue id/],
  ])('%s %j is rejected', (type, params, re) => {
    expect(validateAgentParams(type as string, params as any).join('; ')).toMatch(re as RegExp);
  });

  it('applies the device OS form of local_abs_path when the platform is known (pathsafe.ForOS)', () => {
    expect(validateAgentParams('SCAN_PATH', { path: 'C:\\x' }, 'windows')).toEqual([]);
    expect(validateAgentParams('SCAN_PATH', { path: '/usr/bin/x' }, 'linux')).toEqual([]);
    expect(validateAgentParams('SCAN_PATH', { path: '/usr/bin/x' }, 'windows').join()).toMatch(/absolute path/);
    expect(validateAgentParams('SCAN_PATH', { path: 'C:\\x' }, 'darwin').join()).toMatch(/absolute path/);
    expect(validateAgentParams('SCAN_PATH', { path: '/tmp/a\\b' }, 'linux').join()).toMatch(/forbidden character/);
    // Without a platform the server accepts both forms (LocalAbs).
    expect(validateAgentParams('SCAN_PATH', { path: '/tmp/a\\b' })).toEqual([]);
  });

  it('refuses every slash spelling of the NT namespace prefixes \\??\\ and \\GLOBAL??\\ (core round 7)', () => {
    for (const p of ['/??\\UNC\\host\\x', '\\??/C:/x', '/??', '\\GLOBAL??\\C:\\x', '/global??/UNC/host/x', '\\GlObAl??', '/\\host/share']) {
      expect(validateAgentParams('SCAN_PATH', { path: p }).join()).toMatch(/network \(UNC\)/);
      for (const os of ['windows', 'linux', 'darwin']) expect(validateAgentParams('SCAN_PATH', { path: p }, os).join()).toMatch(/network \(UNC\)/);
    }
    // Names that only look similar stay valid (pathsafe_test.go).
    for (const p of ['/tmp/??', 'C:\\a\\??x', '/GLOBAL', '/x/GLOBAL??/y', '/???', '/GLOBAL???/x']) {
      expect(validateAgentParams('SCAN_PATH', { path: p })).toEqual([]);
    }
  });

  it('converts numeric response parameters to strings and drops empty optionals', () => {
    expect(toAgentParams({ pid: 4242, processName: 'evil.exe', sha256: '' })).toEqual({ pid: '4242', processName: 'evil.exe' });
  });
});

describe('SCAN_DEVICE (decision 15, detect lane)', () => {
  it('takes only a quick or full scope, needs no approval and is not a response action', () => {
    expect(AGENT_COMMAND_CATALOGUE.SCAN_DEVICE.params).toEqual([{ name: 'scope', kind: 'catalog_id', required: true }]);
    expect(AGENT_COMMAND_CATALOGUE.SCAN_DEVICE.needsApproval).toBe(false);
    expect(AGENT_RESPONSE_ACTIONS).not.toContain('SCAN_DEVICE');
    expect(AGENT_GATED_OPERATIONS).not.toContain('SCAN_DEVICE');
    for (const scope of SCAN_DEVICE_SCOPES) expect(validateAgentParams('SCAN_DEVICE', { scope })).toEqual([]);
    expect(validateAgentParams('SCAN_DEVICE', {})).toEqual(['missing parameter "scope"']);
    expect(validateAgentParams('SCAN_DEVICE', { scope: 'everything' })).toEqual(['parameter "scope": must be one of quick, full']);
    expect(validateAgentParams('SCAN_DEVICE', { scope: 'full', path: '/etc' })).toEqual(['undeclared parameter "path"']);
    expect(SCAN_DEVICE_COMMAND_TYPES).toEqual(['SCAN_DEVICE']);
  });
});

describe('BitLocker commands (decision 17, SME MGT-02.1)', () => {
  it('escrow and rotation need no approval; ENABLE_BITLOCKER is a gated agent operation', () => {
    expect(commandNeedsApproval('ESCROW_BITLOCKER_KEY', {})).toBe(false);
    expect(commandNeedsApproval('ROTATE_BITLOCKER_KEY', { volume: 'c', protectorId: '6f1d2c3b-0000-4000-8000-00000000000a' })).toBe(false);
    expect(commandNeedsApproval('ENABLE_BITLOCKER', { volume: 'c' })).toBe(true);
    expect(AGENT_GATED_OPERATIONS).toContain('ENABLE_BITLOCKER');
    expect(GATED_OPERATION_MODULE.ENABLE_BITLOCKER).toBe('bitlocker');
  });
  it('checks the stricter parameter shapes', () => {
    expect(validateAgentParams('ESCROW_BITLOCKER_KEY', {})).toEqual([]);
    expect(validateAgentParams('ESCROW_BITLOCKER_KEY', { volume: 'c', addProtector: 'yes' })).toEqual([]);
    expect(validateAgentParams('ESCROW_BITLOCKER_KEY', { volume: 'cd' })).toHaveLength(1);
    expect(validateAgentParams('ESCROW_BITLOCKER_KEY', { addProtector: 'no' })).toHaveLength(1);
    expect(validateAgentParams('ROTATE_BITLOCKER_KEY', { volume: 'c', protectorId: '6f1d2c3b-0000-4000-8000-00000000000a' })).toEqual([]);
    expect(validateAgentParams('ROTATE_BITLOCKER_KEY', { volume: 'c', protectorId: 'abc' })).toHaveLength(1);
    expect(validateAgentParams('ENABLE_BITLOCKER', { volume: 'c', password: 'x' })).toHaveLength(1);
  });
});

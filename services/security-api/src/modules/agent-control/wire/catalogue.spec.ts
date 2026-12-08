import { existsSync, readFileSync } from 'fs';
import { dirname, join } from 'path';
import { ACTION_CATALOGUE } from '../../response/action-catalogue';
import {
  AGENT_COMMAND_CATALOGUE, AGENT_RESPONSE_ACTIONS, toAgentParams, validateAgentParams,
} from './catalogue';
import { parseGoCatalogue, parseGoParamRegexes } from './go-sync';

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
  });
});

describe('response actions handed to the agent', () => {
  it('are edr_delegate in the server catalogue, need approval, and declare the same params', () => {
    for (const type of AGENT_RESPONSE_ACTIONS) {
      const server = (ACTION_CATALOGUE as any)[type];
      expect(server.mode).toBe('edr_delegate');
      expect(AGENT_COMMAND_CATALOGUE[type].needsApproval).toBe(true);
      expect(AGENT_COMMAND_CATALOGUE[type].params.map((p) => [p.name, p.required]).sort())
        .toEqual(server.parameters.map((p: any) => [p.name, p.required]).sort());
    }
  });

  it('cover every edr_delegate action in the server catalogue', () => {
    const edr = Object.values(ACTION_CATALOGUE).filter((a) => a.mode === 'edr_delegate').map((a) => a.type).sort();
    expect([...AGENT_RESPONSE_ACTIONS].sort()).toEqual(edr);
  });
});

describe('parameter validation mirrors the agent', () => {
  it('accepts well-formed params', () => {
    expect(validateAgentParams('QUARANTINE_FILE', { path: 'C:\\Users\\x\\évil.exe', sha256: 'ab'.repeat(32) })).toEqual([]);
    expect(validateAgentParams('QUARANTINE_FILE', { path: '/tmp/evil' })).toEqual([]);
    expect(validateAgentParams('TERMINATE_PROCESS', { pid: '4242', processName: 'evil.exe' })).toEqual([]);
    expect(validateAgentParams('ISOLATE_ENDPOINT', {})).toEqual([]);
    expect(validateAgentParams('INSTALL_PATCHES', { patchIds: 'kb1,kb2' })).toEqual([]);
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
    ['QUARANTINE_FILE', { path: '/tmp/x\nrm' }, /absolute path/],
    ['BLOCK_HASH', { sha256: 'AB'.repeat(32) }, /lowercase hex/],
    ['RUN_APPROVED_QUERY', { queryId: 'SELECT * FROM users' }, /catalogue id/],
    ['INSTALL_PATCHES', { patchIds: 'kb1,,kb2' }, /catalogue id/],
  ])('%s %j is rejected', (type, params, re) => {
    expect(validateAgentParams(type as string, params as any).join('; ')).toMatch(re as RegExp);
  });

  it('converts numeric response parameters to strings and drops empty optionals', () => {
    expect(toAgentParams({ pid: 4242, processName: 'evil.exe', sha256: '' })).toEqual({ pid: '4242', processName: 'evil.exe' });
  });
});

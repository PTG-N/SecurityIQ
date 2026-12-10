import { existsSync, readFileSync } from 'fs';
import { dirname, join } from 'path';
import { AgentPolicyService, POLICY_SECTIONS } from './agent-policy.service';
import { checkPolicySectionPaths } from './wire/policy-paths';

function repoFile(rel: string): string | null {
  let dir = __dirname;
  for (let i = 0; i < 10; i++) {
    if (existsSync(join(dir, 'proto')) && existsSync(join(dir, 'agent'))) return join(dir, rel);
    dir = dirname(dir);
  }
  return null;
}

describe('policy sections', () => {
  const path = repoFile('docs/agent/CONTRACTS.md');
  const maybe = path && existsSync(path) ? it : it.skip;

  maybe('are exactly the sections CONTRACTS.md documents (incl. collect)', () => {
    const md = readFileSync(path as string, 'utf8');
    const part = md.slice(md.indexOf('## Policy sections'));
    const end = part.indexOf('\n## ', 5);
    const headings = [...(end > 0 ? part.slice(0, end) : part).matchAll(/^### `([a-z_]+)`/gm)].map((m) => m[1]);
    expect(headings.length).toBeGreaterThan(5);
    // `agent` is the core's own section (config keys), not a module heading.
    expect([...POLICY_SECTIONS].filter((s) => s !== 'agent').sort()).toEqual([...headings].sort());
    expect(POLICY_SECTIONS).toContain('collect');
  });
});

describe('SR-04: agent-bound paths in policy', () => {
  it('accepts local absolute paths in both forms', () => {
    expect(checkPolicySectionPaths('telemetry', { fim: { paths: ['/etc', 'C:\\Windows\\System32\\drivers\\etc', 'D:/data'] } })).toEqual([]);
    expect(checkPolicySectionPaths('prevent', {
      schedule: { interval: '24h', paths: ['/home', 'C:\\Users'] }, quick_schedule: { interval: '1h', paths: ['C:\\Users\\*\\Downloads'] },
      canaries: { extra_roots: ['D:\\', '/srv'] }, allow_list: { paths: ['/opt/vendor/*/bin'] },
      hash_sets: ['sets/corp.json', '/var/lib/siq/x.json'], rule_sets: ['yara.json'], exclusions: ['*.tmp', '/proc', 'C:\\pagefile.sys'],
    })).toEqual([]);
  });

  it.each([
    ['telemetry', { fim: { paths: ['\\\\fileserver\\share'] } }, /fim\.paths\[0\].*network \(UNC\)/],
    ['telemetry', { fim: { paths: ['/etc', '//host/share'] } }, /fim\.paths\[1\].*network/],
    ['prevent', { schedule: { paths: ['\\\\?\\C:\\x'] } }, /schedule\.paths\[0\].*network/],
    ['prevent', { quick_schedule: { paths: ['\\\\.\\PhysicalDrive0'] } }, /quick_schedule\.paths\[0\].*network/],
    ['prevent', { canaries: { extra_roots: ['\\??\\C:\\'] } }, /extra_roots\[0\].*network/],
    ['prevent', { allow_list: { paths: ['relative/x'] } }, /allow_list\.paths\[0\].*absolute/],
    ['prevent', { schedule: { paths: ['/tmp/../etc'] } }, /'\.\.'/],
    ['prevent', { hash_sets: ['\\\\attacker\\share\\set.json'] }, /hash_sets\[0\].*network/],
    ['prevent', { rule_sets: ['../../etc/x'] }, /rule_sets\[0\].*'\.\.'/],
    ['prevent', { rule_sets: ['C:rules.json'] }, /forbidden character/],
    ['prevent', { exclusions: ['//host/share/*'] }, /exclusions\[0\].*network/],
    ['prevent', { exclusions: ['x\ny'] }, /forbidden character/],
    ['prevent', { hash_sets: [42] }, /must be a string/],
    ['telemetry', { fim: { paths: '/etc' } }, /must be an array/],
  ])('%s %j is refused', (section, value, re) => {
    expect(checkPolicySectionPaths(section as string, value).join('; ')).toMatch(re as RegExp);
  });

  it('is enforced before a policy is signed, for object and JSON-text sections', () => {
    expect(() => AgentPolicyService.sectionsFrom({ telemetry: { fim: { paths: ['\\\\srv\\share'] } } })).toThrow(/network \(UNC\)/);
    expect(() => AgentPolicyService.sectionsFrom({ prevent: '{"schedule":{"paths":["//srv/share"]}}' })).toThrow(/network \(UNC\)/);
    expect(AgentPolicyService.sectionsFrom({ telemetry: { fim: { paths: ['/etc'] } }, collect: {} }))
      .toEqual({ telemetry: '{"fim":{"paths":["/etc"]}}', collect: '{}' });
  });
});

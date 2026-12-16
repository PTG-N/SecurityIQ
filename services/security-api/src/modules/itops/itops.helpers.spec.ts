import 'reflect-metadata';
import { checkGlob, globMatch } from './glob';
import { lifecycleOf, parseEolDocument, versionInCycle } from './lifecycle';
import { UNAUTHORIZED_BASELINE, verdictFor } from './software-policy';
import { composePatchSection, parseWindow, validTimezone, windowOpen } from './windows';
import { releaseDecision, splitWaves, tally } from './rollout';
import { AGENT_JOB_CATALOGUE, jobState } from './jobs';
import { returned, hardwareView, encryptionState } from './itops-sql';
import { CAPABILITY_KEY } from '../../common/auth/capabilities.guard';
import {
  AgentJobsController, EndpointDeploymentController, EndpointPostureController, EndpointViewsController, ItHygieneController,
  MaintenanceWindowController, SensorRolloutController, SoftwareDeploymentController,
} from './itops.controllers';

describe('globs (same syntax as the agent software section)', () => {
  it.each([
    ['qBittorrent*', 'qbittorrent', true], ['*uTorrent*', 'µTorrent uTorrent 3.6', true], ['openssl', 'OpenSSL', true],
    ['openssl', 'openssl-libs', false], ['*rig*ne*', 'XMRig miner', true], ['Tor Browser*', 'Firefox', false],
  ])('%s ~ %s -> %s', (g, t, ok) => expect(globMatch(g, t)).toBe(ok));
  it('refuses empty, match-all, other wildcards and control characters', () => {
    for (const bad of ['', '   ', '*', '**', 'a?b', 'a[b]', 'x\ny', 'x'.repeat(257)]) expect(checkGlob(bad)).not.toBeNull();
    expect(checkGlob('7-Zip*')).toBeNull();
  });
});

describe('end-of-life documents', () => {
  const doc = { format: 'securityiq.eol/v1', version: '2026.12', products: [
    { key: 'python', name: 'Python', match: ['python3*'], cycles: [{ cycle: '3.8', eol: '2024-10-07' }, { cycle: '3.12', eol: '2028-10-31' }, { cycle: '3.13', eol: false }] },
    { key: 'openssl', name: 'OpenSSL', match: ['openssl'], cycles: [{ cycle: '3.0', eol: '2027-01-30' }] },
  ] };
  const now = new Date('2026-12-16T00:00:00Z');
  it('validates strictly: unknown fields, scripts or URLs have nowhere to go', () => {
    expect(typeof parseEolDocument(doc)).toBe('object');
    expect(parseEolDocument({ ...doc, url: 'https://x' })).toMatch(/unknown field/);
    expect(parseEolDocument({ ...doc, format: 'x' })).toMatch(/format/);
    expect(parseEolDocument({ ...doc, products: [{ ...doc.products[0], command: 'rm -rf /' }] })).toMatch(/unknown field/);
    expect(parseEolDocument({ ...doc, products: [{ ...doc.products[0], cycles: [{ cycle: '3.8', eol: 'soon' }] }] })).toMatch(/YYYY-MM-DD/);
    expect(parseEolDocument({ ...doc, products: [doc.products[0], doc.products[0]] })).toMatch(/twice/);
  });
  it('matches versions to cycles by prefix (3.0 holds 3.0.2-0ubuntu1, not 3.01)', () => {
    expect(versionInCycle('3.0.2-0ubuntu1.14', '3.0')).toBe(true);
    expect(versionInCycle('1:3.0.2', '3.0')).toBe(true);
    expect(versionInCycle('3.01', '3.0')).toBe(false);
  });
  it('status is eol, eol_soon, supported or unknown, never supported by default', () => {
    const d = parseEolDocument(doc) as any;
    expect(lifecycleOf('python3.8', '3.8.10-0ubuntu1', d.products, now).status).toBe('eol');
    expect(lifecycleOf('python3.12', '3.12.1', d.products, now).status).toBe('supported');
    expect(lifecycleOf('python3.13', '3.13.0', d.products, now).status).toBe('supported');
    expect(lifecycleOf('openssl', '3.0.13', d.products, now).status).toBe('eol_soon');
    expect(lifecycleOf('openssl', '1.1.1', d.products, now)).toMatchObject({ status: 'unknown', product: 'openssl' });
    expect(lifecycleOf('vim', '9.0', d.products, now).status).toBe('unknown');
    expect(lifecycleOf('python3.8', '3.8.10', [], now).status).toBe('unknown');
  });
});

describe('software control verdicts', () => {
  const p = [
    { id: 'a', name_glob: 'TeamViewer*', publisher_glob: null, verdict: 'approved' as const },
    { id: 'b', name_glob: 'TeamViewer*', publisher_glob: '*Unknown*', verdict: 'unauthorized' as const },
    { id: 'c', name_glob: '*uTorrent*', publisher_glob: null, verdict: 'unauthorized' as const },
  ];
  it('unauthorized wins over approved; publisher narrows; unlisted otherwise', () => {
    expect(verdictFor('TeamViewer 15', 'TeamViewer Germany GmbH', p)).toEqual({ verdict: 'approved', policyId: 'a' });
    expect(verdictFor('TeamViewer 15', 'Unknown Ltd', p)).toEqual({ verdict: 'unauthorized', policyId: 'b' });
    expect(verdictFor('uTorrent', '', p).verdict).toBe('unauthorized');
    expect(verdictFor('7-Zip', 'Igor Pavlov', p)).toEqual({ verdict: 'unlisted', policyId: null });
  });
  it('the baseline is valid globs mapped to controls', () => {
    for (const c of UNAUTHORIZED_BASELINE) {
      expect(c.controls).toContain('CIS 2.3');
      for (const g of c.globs) expect(checkGlob(g)).toBeNull();
    }
  });
});

describe('maintenance windows', () => {
  it('parses and refuses bad input', () => {
    expect(parseWindow({ name: 'Weekend', days: ['Saturday', 'sun'], start: '22:00', end: '04:00', timezone: 'Asia/Kolkata' }))
      .toEqual({ name: 'Weekend', deviceGroup: null, days: ['sat', 'sun'], start: '22:00', end: '04:00', timezone: 'Asia/Kolkata', reason: '' });
    expect(parseWindow({ name: 'All', days: ['*'], start: '00:00', end: '24:00' })).toMatchObject({ days: ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'], timezone: 'UTC' });
    const bad = parseWindow({ name: '', days: ['funday'], start: '25:00', end: '25:00', timezone: 'Mars/Base', device_group: 'Bad Group' });
    expect(Array.isArray(bad) && bad.length).toBeGreaterThanOrEqual(5);
    expect(validTimezone('Europe/London')).toBe(true);
    expect(validTimezone('../../etc')).toBe(false);
  });
  it('composes the patch section: other keys kept, one timezone, no windows removes the key', () => {
    const cur = JSON.stringify({ reboot: 'never', maintenance_windows: [{ days: ['mon'], start: '01:00', end: '02:00' }], timezone: 'UTC' });
    expect(composePatchSection(cur, [{ days: ['sat'], start_time: '22:00', end_time: '04:00', timezone: 'Asia/Kolkata' }]))
      .toEqual({ reboot: 'never', timezone: 'Asia/Kolkata', maintenance_windows: [{ days: ['sat'], start: '22:00', end: '04:00' }] });
    expect(composePatchSection(cur, [])).toEqual({ reboot: 'never', timezone: 'UTC' });
    expect(composePatchSection(cur, [{ days: ['sat'], start_time: '1', end_time: '2', timezone: 'UTC' }, { days: ['sun'], start_time: '1', end_time: '2', timezone: 'Asia/Kolkata' }]))
      .toMatch(/one timezone/);
    expect(composePatchSection('[1]', [])).toMatch(/not a JSON object/);
  });
  it('is open as the agent computes it, including past midnight', () => {
    const w = [{ days: ['sat'], start_time: '22:00', end_time: '04:00', timezone: 'UTC' }];
    expect(windowOpen(w, new Date('2026-12-05T23:00:00Z'))).toBe(true); // Saturday 23:00
    expect(windowOpen(w, new Date('2026-12-06T03:00:00Z'))).toBe(true); // Sunday 03:00, from Saturday
    expect(windowOpen(w, new Date('2026-12-06T05:00:00Z'))).toBe(false);
    expect(windowOpen(w, new Date('2026-12-07T23:00:00Z'))).toBe(false); // Monday
    const ist = [{ days: ['mon'], start_time: '09:00', end_time: '10:00', timezone: 'Asia/Kolkata' }];
    expect(windowOpen(ist, new Date('2026-12-07T03:45:00Z'))).toBe(true); // 09:15 IST Monday
  });
});

describe('staged rollouts', () => {
  it('splits into waves with an optional pilot', () => {
    expect(splitWaves(['a', 'b', 'c', 'd', 'e'], 2)).toEqual([['a', 'b', 'c'], ['d', 'e']]);
    expect(splitWaves(['a', 'b', 'c', 'd', 'e'], 3, 1)).toEqual([['a'], ['b', 'c'], ['d', 'e']]);
    expect(splitWaves(['a'], 5)).toEqual([['a']]);
    expect(splitWaves([], 2)).toEqual([]);
  });
  it('releases only a finished wave within its failure budget', () => {
    expect(tally(['completed', 'failed', 'proposed', null])).toEqual({ total: 4, succeeded: 1, failed: 1, pending: 2 });
    expect(releaseDecision('running', 1, 3, tally(['completed', 'proposed']), 0).ok).toBe(false);
    expect(releaseDecision('running', 1, 3, tally(['completed', 'failed']), 0).ok).toBe(false);
    expect(releaseDecision('running', 1, 3, tally(['completed', 'failed']), 1).ok).toBe(true);
    expect(releaseDecision('halted', 1, 3, tally(['completed']), 0).reason).toMatch(/halted/);
    expect(releaseDecision('running', 3, 3, tally(['completed']), 0).reason).toMatch(/every wave/);
  });
});

describe('agent jobs', () => {
  it('are query ids only, all read-only collect queries', () => {
    for (const j of AGENT_JOB_CATALOGUE) expect(j.id).toMatch(/^[a-z_]+$/);
    expect(AGENT_JOB_CATALOGUE.map((j) => j.id)).toContain('processes');
    expect(jobState('issued', 'queued')).toBe('pending');
    expect(jobState('cancelled', 'expired')).toBe('cancelled');
    expect(jobState('issued', 'unsupported')).toBe('failed');
  });
});

describe('shared readers', () => {
  it('returned() unwraps UPDATE results, passes INSERT rows', () => {
    expect(returned([[{ a: 1 }], 1])).toEqual([{ a: 1 }]);
    expect(returned([{ a: 1 }])).toEqual([{ a: 1 }]);
    expect(returned(undefined)).toEqual([]);
  });
  it('hardware never invents values; encryption unknown when not measured', () => {
    expect(hardwareView(undefined)).toMatchObject({ manufacturer: null, memoryMb: null, reported: false });
    expect(hardwareView({ hardware: { rows: [{ manufacturer: 'Dell Inc.', memory_mb: 16000 }] }, system_info: { rows: [{ serial: 'S1' }] } }))
      .toMatchObject({ manufacturer: 'Dell Inc.', memoryMb: 16000, serial: 'S1', reported: true });
    expect(encryptionState(undefined)).toBe('unknown');
    expect(encryptionState({ disk_encryption: { rows: [{ protected: true }], supported: true } })).toBe('on');
    expect(encryptionState({ disk_encryption: { rows: [], supported: false } })).toBe('unknown');
  });
});

describe('RBAC: every itops route requires an existing capability; device changes are only proposed', () => {
  const controllers = [ItHygieneController, EndpointPostureController, MaintenanceWindowController, SoftwareDeploymentController,
    EndpointDeploymentController, SensorRolloutController, EndpointViewsController, AgentJobsController];
  const routes: Array<{ name: string; caps: string[] }> = [];
  for (const C of controllers) {
    for (const name of Object.getOwnPropertyNames(C.prototype).filter((n) => n !== 'constructor')) {
      const handler = (C.prototype as any)[name];
      if (Reflect.getMetadata('method', handler) === undefined) continue;
      routes.push({ name: `${C.name}.${name}`, caps: [Reflect.getMetadata(CAPABILITY_KEY, handler)].filter(Boolean) });
    }
  }
  it('has a capability on every handler', () => {
    expect(routes.length).toBeGreaterThanOrEqual(63);
    for (const r of routes) expect([r.name, r.caps.length]).toEqual([r.name, 1]);
  });
  it('deploy routes need response:recommend, approval needs response:approve', () => {
    const cap = (n: string) => routes.find((r) => r.name === n)!.caps[0];
    expect(cap('EndpointPostureController.deploy')).toBe('response:recommend');
    expect(cap('EndpointPostureController.bulk')).toBe('response:recommend');
    expect(cap('SoftwareDeploymentController.deploy')).toBe('response:recommend');
    expect(cap('MaintenanceWindowController.approve')).toBe('response:approve');
    expect(cap('EndpointPostureController.scan')).toBe('endpoint:agent_manage');
    expect(cap('EndpointViewsController.queueJob')).toBe('endpoint:live_query');
  });
});

describe('a withdrawn response action (halted rollout) can be neither approved nor executed', () => {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const { ResponseService } = require('../response/response.service');
  const action = { actionKey: 'RESP-X', status: 'rejected', requestedBy: 'a', approvedBy: [], failureReason: 'rollout halted: bad patch' };
  const manager = { findOne: async () => ({ ...action }), save: jest.fn() };
  const svc = new ResponseService({ manager: { ...manager, transaction: (cb: any) => cb(manager) } } as any, { append: jest.fn() } as any, {} as any, {} as any);
  const p = { tenantId: 't', userId: 'b', capabilities: new Set(['*']) } as any;
  it('approve and execute refuse it', async () => {
    await expect(svc.approve(p, 'RESP-X')).rejects.toThrow();
    await expect(svc.execute(p, 'RESP-X')).rejects.toThrow();
    expect(manager.save).not.toHaveBeenCalled();
  });
});

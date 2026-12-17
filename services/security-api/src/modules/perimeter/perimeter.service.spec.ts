import { BadRequestException, ConflictException, ForbiddenException } from '@nestjs/common';
import { DlpService } from './dlp.service';
import { NetworkSecurityService } from './network-security.service';
import { PerimeterService } from './perimeter.service';
import { composeDlpSection } from './perimeter-wire';
import { sectionDetector, parseDetector } from './dlp-detectors';

const T = '00000000-0000-0000-0000-000000000001';
const principal = (userId: string) => ({ userId, tenantId: T, roles: [], capabilities: new Set<string>() }) as any;

/** A manager whose query() answers by the first matching SQL fragment. */
function manager(answers: Array<[RegExp, (params: unknown[]) => unknown]>) {
  const calls: Array<{ sql: string; params: unknown[] }> = [];
  return {
    calls,
    query: jest.fn(async (sql: string, params: unknown[] = []) => {
      calls.push({ sql, params });
      for (const [re, fn] of answers) if (re.test(sql)) return fn(params);
      return [];
    }),
  } as any;
}

const audit = { append: jest.fn(async () => undefined) } as any;

describe('PerimeterService', () => {
  const policies = { targetFor: jest.fn(), publish: jest.fn(async (_m: any, _t: string, _a: string, sections: any, group: any) => ({ version: '7', sections, deviceGroup: group })) } as any;
  const svc = new PerimeterService(audit, policies, {} as any);

  it('summary counts 24 h per source and states what it cannot know', async () => {
    const m = manager([[/FROM security_event e\s+WHERE e.tenant_id = \$1 AND e.source = 'AGENT' AND e.occurred_at/, () => [
      { event_type: 'web_block', module: 'webfilter', status: 'blocked', method: 'dns', decided_by: '', action: '', channel: '', n: 4, devices: 2 },
      { event_type: 'access_connection', module: 'accessgw', status: 'allowed', method: '', decided_by: 'gateway', action: '', channel: '', n: 10, devices: 1 },
      { event_type: 'access_connection', module: 'accessgw', status: 'blocked', method: '', decided_by: 'gateway', action: '', channel: '', n: 3, devices: 1 },
      { event_type: 'firewall_block', module: 'firewall', status: 'detected', method: '', decided_by: '', action: '', channel: '', n: 5, devices: 1 },
      { event_type: 'detection', module: 'netdetect', status: 'detected', method: '', decided_by: '', action: '', channel: '', n: 2, devices: 1 },
      { event_type: 'detection', module: 'prevent', status: 'detected', method: '', decided_by: '', action: '', channel: '', n: 9, devices: 1 },
      { event_type: 'dlp_match', module: 'dlp', status: 'quarantined', method: '', decided_by: '', action: 'blocked', channel: 'removable', n: 1, devices: 1 },
    ]]]);
    const s = await svc.summary(m, T);
    expect(s.sources.web_filter).toMatchObject({ inspected: null, blocked: 4, blocked_dns: 4 });
    expect(s.sources.private_access).toEqual({ inspected: 13, allowed: 10, blocked: 3 });
    expect(s.sources.host_firewall).toMatchObject({ blocked: 0, would_block_audit: 5 });
    expect(s.sources.network_detections).toEqual({ detections: 2 });
    expect(s.blocked_total).toBe(4 + 3 + 0 + 1);
  });

  it('publishes the compiled lists into the group\'s webfilter section and keeps other sections', async () => {
    policies.targetFor.mockResolvedValueOnce({ sections: { respond: '{}', webfilter: JSON.stringify({ enabled: true, upstreams: ['10.0.0.53'], log_queries: 'all' }) } });
    const m = manager([[/FROM perimeter_rule/, () => [
      { rule_key: 'a', surface: 'dns', kind: 'domain', value: 'evil.example', action: 'block', enabled: true },
      { rule_key: 'b', surface: 'web', kind: 'url', value: 'files.example', action: 'block', enabled: true },
    ]]]);
    const out = await svc.publishWebfilter(m, T, 'u1', { device_group: 'pilot' });
    expect(out.webfilter).toMatchObject({ enabled: true, upstreams: ['10.0.0.53'], log_queries: 'all', block_domains: ['evil.example', 'files.example'] });
    const sections = policies.publish.mock.calls[0][3];
    expect(Object.keys(sections).sort()).toEqual(['respond', 'webfilter']);
    expect(policies.publish.mock.calls[0][4]).toBe('pilot');
  });

  it('refuses to publish without upstreams (never guesses resolvers)', async () => {
    policies.targetFor.mockResolvedValueOnce(null);
    await expect(svc.publishWebfilter(manager([]), T, 'u1', {})).rejects.toBeInstanceOf(BadRequestException);
  });

  it('ACL check: an unknown device id is denied', async () => {
    const m = manager([]);
    await expect(svc.aclCheck(m, T, { host: 'wiki.corp.example', device_id: 'DEV-NOPE' })).resolves.toMatchObject({ decision: 'deny', reason: 'unknown_device' });
  });

  it('access-log ingest refuses a device that is not a registered gateway', async () => {
    const ds = { transaction: async (fn: any) => fn(manager([[/set_config/, () => []]])), query: jest.fn() } as any;
    const s = new PerimeterService(audit, policies, { upload: jest.fn() } as any, ds);
    await expect(s.ingestAccessLog({ tenantId: T, deviceId: 'D1', platform: 'linux' }, { records: [] }, 10))
      .rejects.toBeInstanceOf(ForbiddenException);
  });
});

describe('NetworkSecurityService.apply', () => {
  it('saves policy network-security and requests a host-firewall rollout for the group', async () => {
    const firewall = {
      savePolicy: jest.fn(async () => ({ version: 3 })),
      requestRollout: jest.fn(async () => ({ id: 'r1', needs_approval: true })),
    } as any;
    const svc = new NetworkSecurityService(audit, firewall, {} as any, {} as any);
    const m = manager([[/FROM perimeter_fw_rule/, () => [{ rule_key: 'block-smb', position: 1, direction: 'inbound', action: 'block', protocol: 'tcp',
      local_ports: ['445'], remote_ports: [], remote_addresses: [], enabled: true }]]]);
    const out = await svc.apply(m, principal('u1'), { device_group: 'pilot', mode: 'enforce' });
    const saved = firewall.savePolicy.mock.calls[0][2];
    expect(saved.policy_key).toBe('network-security');
    expect(saved.document).toEqual({ enabled: true, mode: 'enforce', default_inbound: 'allow',
      rules: [{ id: 'block-smb', direction: 'inbound', action: 'block', protocol: 'tcp', local_ports: ['445'] }] });
    expect(firewall.requestRollout.mock.calls[0][2]).toMatchObject({ action: 'apply', policy_key: 'network-security', device_group: 'pilot' });
    expect(out.rollout).toEqual({ id: 'r1', needs_approval: true });
  });
  it('refuses to apply an empty rule set', async () => {
    const svc = new NetworkSecurityService(audit, {} as any, {} as any, {} as any);
    await expect(svc.apply(manager([]), principal('u1'), {})).rejects.toBeInstanceOf(BadRequestException);
  });
});

describe('DlpService enforcement rollouts', () => {
  const det = { detector_key: 'cards', name: '', kind: 'builtin', builtin: 'card_number', keywords: null, pattern: null, case_sensitive: false,
    min_matches: 1, severity: 'high', enabled: true };
  const settings = { enabled: true, watched_folders: [], extensions: [], max_file_bytes: 10485760, max_files_per_minute: 120,
    removable_enabled: true, removable_action: 'block' };
  const composed = composeDlpSection(settings as any, [sectionDetector(parseDetector({ id: 'cards', kind: 'builtin', builtin: 'card_number', severity: 'high' }))]);

  function setup(devices: string[], held: string | null) {
    const rollouts: Record<string, any> = {};
    const m = manager([
      [/FROM dlp_detector/, () => [det]],
      [/FROM dlp_settings/, () => [settings]],
      [/FROM device_agent d/, () => devices.map((device_id) => ({ device_id }))],
      [/INSERT INTO dlp_rollout/, (p) => { const r = { id: '11111111-1111-4111-8111-111111111111', action: p[1], device_group: p[2], section_sha256: p[3],
        target_devices: p[4], status: 'pending_approval', reason: p[5], requested_by: p[6], approved_by: null }; rollouts[r.id] = r; return [r]; }],
      [/SELECT .* FROM dlp_rollout WHERE tenant_id = \$1 AND id = \$2/s, (p) => [rollouts[p[1] as string]].filter(Boolean)],
      [/UPDATE dlp_rollout SET approved_by/, (p) => { const r = rollouts[p[1] as string]; r.approved_by = p[2]; return [r]; }],
      [/UPDATE dlp_rollout SET status = 'dispatched'/, (p) => { const r = rollouts[p[1] as string]; r.status = 'dispatched'; r.dispatch_summary = JSON.parse(p[2] as string); return [r]; }],
    ]);
    const policies = { targetFor: jest.fn(async () => (held === null ? null : { sections: { dlp: held } })) } as any;
    const commands = { issue: jest.fn(async (_m: any, i: any) => ({ id: `c-${i.deviceId}` })) } as any;
    return { m, svc: new DlpService(audit, policies, commands, {} as any), commands };
  }

  it('refuses to arm a group that does not hold the composed section', async () => {
    const { m, svc } = setup(['D1'], null);
    await expect(svc.requestRollout(m, principal('u1'), { action: 'apply' })).rejects.toBeInstanceOf(ConflictException);
  });

  it('one device: dispatched at once with the exact section hash', async () => {
    const { m, svc, commands } = setup(['D1'], composed.text);
    const out = await svc.requestRollout(m, principal('u1'), { action: 'apply' });
    expect(out).toMatchObject({ status: 'dispatched', needs_approval: false });
    expect(commands.issue.mock.calls[0][1]).toMatchObject({ deviceId: 'D1', type: 'APPLY_DLP_POLICY', params: { policySha256: composed.sha256 } });
  });

  it('more devices: waits for a different person', async () => {
    const { m, svc, commands } = setup(['D1', 'D2'], composed.text);
    const r = await svc.requestRollout(m, principal('u1'), { action: 'apply' });
    expect(r).toMatchObject({ status: 'pending_approval', needs_approval: true });
    expect(commands.issue).not.toHaveBeenCalled();
    await expect(svc.approve(m, principal('u1'), r.id, {})).rejects.toBeInstanceOf(ForbiddenException);
    const done = await svc.approve(m, principal('u2'), r.id, {});
    expect(done.status).toBe('dispatched');
    expect(commands.issue).toHaveBeenCalledTimes(2);
  });

  it('remove needs no section', async () => {
    const { m, svc, commands } = setup(['D1'], null);
    await svc.requestRollout(m, principal('u1'), { action: 'remove' });
    expect(commands.issue.mock.calls[0][1]).toMatchObject({ type: 'REMOVE_DLP_POLICY', params: {} });
  });
});

describe('audit payloads (hash chain)', () => {
  it('never carry undefined values into the chain', async () => {
    const { auditAppend } = await import('./audit-payload');
    const seen: any[] = [];
    await auditAppend({ append: async (_m: any, e: any) => { seen.push(e); return e; } } as any, {} as any,
      { tenantId: T, actor: 'u1', action: 'dlp.detector_saved', targetType: 'dlp_detector', targetId: 'k', payload: { kind: 'keywords', builtin: undefined, n: 2 } });
    expect(seen[0].payload).toEqual({ kind: 'keywords', n: 2 });
    expect(Object.keys(seen[0].payload)).not.toContain('builtin');
  });
});

import { readFileSync } from 'fs';
import { join } from 'path';
import { BadRequestException, ConflictException } from '@nestjs/common';
import { capabilitiesFor } from '../../../common/auth/capabilities';
import { Principal } from '../../../common/auth/principal';
import { SelfApprovalError } from '../../../common/auth/separation-of-duties';
import { CommandRefusedError } from '../agent-command.service';
import { ROLLOUT_ONLY_COMMANDS } from '../wire/catalogue';
import * as SQL from './firewall-sql';
import { FirewallInputError, deviceFirewallState, sectionText, sha256Hex, validateFirewallDocument } from './firewall-wire';
import { FirewallService } from './firewall.service';

const TENANT = '11111111-1111-4111-8111-111111111111';
const alice: Principal = { userId: 'alice', tenantId: TENANT, roles: ['PLATFORM_ADMIN'], capabilities: capabilitiesFor(['PLATFORM_ADMIN']) };
const carol: Principal = { userId: 'carol', tenantId: TENANT, roles: ['CISO'], capabilities: capabilitiesFor(['CISO']) };

/** The example policy of docs/agent/HOST-FIREWALL.md section 2 (the agent's config_test uses it too). */
function docExample(): Record<string, unknown> {
  const doc = readFileSync(join(__dirname, '../../../../../../docs/agent/HOST-FIREWALL.md'), 'utf8');
  const m = /```json\n([\s\S]*?)\n```/.exec(doc);
  return JSON.parse(m![1]);
}

describe('firewall policy validation mirrors the agent', () => {
  it('accepts the documented example', () => {
    expect(validateFirewallDocument(docExample())).toEqual({ enabled: true, mode: 'enforce', default_inbound: 'block', groups: 2, rules: 5 });
  });

  it('defaults to audit mode and allow', () => {
    expect(validateFirewallDocument({ enabled: true })).toMatchObject({ mode: 'audit', default_inbound: 'allow', rules: 0 });
  });

  const rule = (extra: Record<string, unknown>) => ({ enabled: true, rules: [{ id: 'r1', direction: 'inbound', action: 'block', ...extra }] });
  it.each([
    ['unknown top key', { enabled: true, script: 'rm -rf /' }],
    ['unknown rule key', rule({ command: 'x' })],
    ['bad mode', { enabled: true, mode: 'learn' }],
    ['window', { rollback_window: '10s' }],
    ['grace >= window', { rollback_window: '1m', unreachable_grace: '1m' }],
    ['rate', { log_rate_per_second: 1000 }],
    ['id', { rules: [{ id: 'R 1', direction: 'inbound', action: 'block' }] }],
    ['reserved id', { rules: [{ id: 'default_inbound', direction: 'inbound', action: 'block' }] }],
    ['duplicate id', { groups: [{ id: 'g', rules: [{ id: 'a', direction: 'inbound', action: 'block' }] }], rules: [{ id: 'a', direction: 'inbound', action: 'block' }] }],
    ['ports without protocol', rule({ local_ports: ['22'] })],
    ['port range backwards', rule({ protocol: 'tcp', local_ports: ['90-80'] })],
    ['port junk', rule({ protocol: 'tcp', local_ports: ['22; rm'] })],
    ['/0', rule({ remote_addresses: ['0.0.0.0/0'] })],
    ['name', rule({ remote_addresses: ['evil.example'] })],
    ['zone', rule({ remote_addresses: ['fe80::1%eth0'] })],
    ['unc app path', rule({ application: { path: '\\\\server\\share\\x.exe' } })],
    ['relative app path', rule({ application: { path: 'bin/x' } })],
    ['profile', rule({ profiles: ['home'] })],
    ['control char', rule({ name: 'a\u0007b' })],
  ])('refuses %s', (_, doc) => {
    expect(() => validateFirewallDocument(doc)).toThrow(FirewallInputError);
  });

  it('the section text hash is the SHA-256 of the exact signed bytes', () => {
    const { text, sha256 } = sectionText({ enabled: true, mode: 'enforce' });
    expect(text).toBe('{"enabled":true,"mode":"enforce"}');
    expect(sha256).toBe(sha256Hex(text));
    expect(sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it('per-device state', () => {
    const sha = 'ab'.repeat(32);
    expect(deviceFirewallState({ last_state: 'applied', applied_sha256: sha, expected_sha256: sha, expected_action: 'apply' })).toBe('in_sync');
    expect(deviceFirewallState({ last_state: 'applied', applied_sha256: 'cd'.repeat(32), expected_sha256: sha, expected_action: 'apply' })).toBe('pending');
    expect(deviceFirewallState({ last_state: 'drift', expected_sha256: sha, expected_action: 'apply' })).toBe('drift');
    expect(deviceFirewallState({ last_state: 'rolled_back', expected_sha256: sha, expected_action: 'apply' })).toBe('rolled_back');
    expect(deviceFirewallState({ last_state: 'removed', expected_action: 'remove' })).toBe('in_sync');
    expect(deviceFirewallState({})).toBe('not_applied');
  });

  it('firewall commands are rollout-only', () => {
    expect(ROLLOUT_ONLY_COMMANDS).toEqual(expect.arrayContaining(['APPLY_FIREWALL_POLICY', 'REMOVE_FIREWALL_POLICY']));
  });
});

/** In-memory stand-in for the two tables and the device list. */
function setup(deviceCount: number) {
  const policies = new Map<string, any>();
  const rollouts: any[] = [];
  const devices = Array.from({ length: deviceCount }, (_, i) => `DEV-${String(i).padStart(16, '0')}`);
  const audit: any[] = [];
  const issued: any[] = [];
  const published: any[] = [];
  let nextId = 1;
  const m = {
    query: async (sql: string, p: any[]) => {
      switch (sql) {
        case SQL.UPSERT_POLICY_SQL: {
          const prev = policies.get(p[1]);
          const row = { policy_key: p[1], name: p[2], description: p[3], document: JSON.parse(p[4]), section_text: p[5], section_sha256: p[6],
            version: prev ? prev.version + (prev.section_sha256 === p[6] ? 0 : 1) : 1 };
          policies.set(p[1], row);
          return [row];
        }
        case SQL.GET_POLICY_SQL: return policies.has(p[1]) ? [policies.get(p[1])] : [];
        case SQL.LIST_POLICIES_SQL: return [...policies.values()];
        case SQL.TARGET_DEVICES_SQL: return devices.map((device_id) => ({ device_id }));
        case SQL.INSERT_ROLLOUT_SQL: {
          const row = { id: `aaaaaaaa-aaaa-4aaa-8aaa-${String(nextId++).padStart(12, '0')}`, action: p[1], policy_key: p[2], policy_version: p[3],
            device_group: p[4], section_text: p[5], section_sha256: p[6], target_devices: p[7], status: p[8], reason: p[9], requested_by: p[10],
            approved_by: null, agent_policy_version: null };
          rollouts.push(row);
          return [row];
        }
        case SQL.GET_ROLLOUT_SQL: return rollouts.filter((r) => r.id === p[1]);
        case SQL.APPROVE_ROLLOUT_SQL: {
          const r = rollouts.find((x) => x.id === p[1] && x.status === 'pending_approval' && !x.approved_by);
          if (!r) return [];
          if (p[2] === r.requested_by) throw new Error('violates check constraint firewall_rollout_sod_ck');
          r.approved_by = p[2];
          return [r];
        }
        case SQL.DECIDE_ROLLOUT_SQL: {
          const r = rollouts.find((x) => x.id === p[1] && x.status === 'pending_approval');
          if (!r) return [];
          r.status = p[2];
          return [r];
        }
        case SQL.MARK_DISPATCHED_SQL: {
          const r = rollouts.find((x) => x.id === p[1]);
          if (r.target_devices > 1 && !r.approved_by) throw new Error('violates check constraint firewall_rollout_two_person_ck');
          Object.assign(r, { status: 'dispatched', agent_policy_version: p[2] ?? r.agent_policy_version, dispatch_summary: JSON.parse(p[3]), dispatched_at: new Date() });
          return [r];
        }
        case SQL.CURRENT_ROLLOUTS_SQL: {
          const out = new Map<string | null, any>();
          for (const r of rollouts.filter((x) => x.status === 'dispatched')) out.set(r.device_group ?? null, r);
          return [...out.values()];
        }
        case SQL.DEVICE_STATUS_SQL: return devices.map((device_id) => ({ device_id, device_group: null, status: null }));
        default: throw new Error(`unexpected SQL: ${sql.slice(0, 80)}`);
      }
    },
  };
  const policiesSvc = {
    targetFor: jest.fn(async () => ({ version: '7', sections: { respond: '{"allow_hosts":["10.0.0.1"]}' } })),
    publish: jest.fn(async (_m: any, _t: string, _a: string, sections: any, group: any) => { published.push({ sections, group }); return { version: '8', sections }; }),
  };
  const commands = {
    issue: jest.fn(async (_m: any, input: any) => {
      if (input.deviceId === 'DEV-REFUSED') throw new CommandRefusedError('Device DEV-REFUSED has no active enrolled agent.');
      issued.push(input);
      return { id: `cmd-${issued.length}` };
    }),
  };
  const auditSvc = { append: jest.fn(async (_m: any, e: any) => { audit.push(e); }) };
  const svc = new FirewallService(auditSvc as any, policiesSvc as any, commands as any);
  return { svc, m: m as any, policies, rollouts, devices, audit, issued, published, policiesSvc };
}

describe('firewall rollouts', () => {
  const doc = { enabled: true, mode: 'enforce', default_inbound: 'block', rules: [{ id: 'no-telnet', direction: 'outbound', action: 'block', protocol: 'tcp', remote_ports: [23] }] };

  it('saves a policy (validated, audited, versioned on change)', async () => {
    const s = setup(1);
    const r1 = await s.svc.savePolicy(s.m, alice, { policy_key: 'baseline', name: 'Baseline', document: doc });
    const r2 = await s.svc.savePolicy(s.m, alice, { policy_key: 'baseline', name: 'Baseline', document: doc });
    const r3 = await s.svc.savePolicy(s.m, alice, { policy_key: 'baseline', name: 'Baseline', document: { ...doc, mode: 'audit' } });
    expect([r1.version, r2.version, r3.version]).toEqual([1, 1, 2]);
    expect(r1.section_sha256).toBe(sha256Hex(JSON.stringify(doc)));
    expect(s.audit.filter((a) => a.action === 'firewall.policy_saved')).toHaveLength(3);
    await expect(s.svc.savePolicy(s.m, alice, { policy_key: 'bad', document: { enabled: true, run: 'x' } })).rejects.toBeInstanceOf(BadRequestException);
  });

  it('one device: published and issued at once, bound to the section hash', async () => {
    const s = setup(1);
    await s.svc.savePolicy(s.m, alice, { policy_key: 'baseline', document: doc });
    const r = await s.svc.requestRollout(s.m, alice, { policy_key: 'baseline', device_group: 'local-pilot', reason: 'test' });
    expect(r.status).toBe('dispatched');
    expect(r.needs_approval).toBe(false);
    const sha = sha256Hex(JSON.stringify(doc));
    expect(s.published[0].group).toBe('local-pilot');
    expect(s.published[0].sections.firewall).toBe(JSON.stringify(doc));
    expect(s.published[0].sections.respond).toBe('{"allow_hosts":["10.0.0.1"]}');
    expect(s.issued).toEqual([expect.objectContaining({ type: 'APPLY_FIREWALL_POLICY', params: { policySha256: sha }, approvalRef: r.id })]);
  });

  it('more than one device: waits for a different person, then dispatches to every device', async () => {
    const s = setup(3);
    await s.svc.savePolicy(s.m, alice, { policy_key: 'baseline', document: doc });
    const r = await s.svc.requestRollout(s.m, alice, { policy_key: 'baseline' });
    expect(r.status).toBe('pending_approval');
    expect(r.needs_approval).toBe(true);
    expect(s.issued).toHaveLength(0);
    await expect(s.svc.dispatch(s.m, TENANT, 'alice', r.id)).rejects.toBeInstanceOf(ConflictException);
    await expect(s.svc.approve(s.m, alice, r.id, {})).rejects.toBeInstanceOf(SelfApprovalError);
    const done = await s.svc.approve(s.m, carol, r.id, { note: 'change CHG-1' });
    expect(done.status).toBe('dispatched');
    expect(done.approved_by).toBe('carol');
    expect(s.issued.map((i) => i.deviceId)).toEqual(s.devices);
    await expect(s.svc.approve(s.m, carol, r.id, {})).rejects.toBeInstanceOf(ConflictException);
    expect(s.audit.map((a) => a.action)).toEqual(expect.arrayContaining(['firewall.rollout_requested', 'firewall.rollout_approved', 'firewall.rollout_dispatched']));
  });

  it('rejects, refuses disabled policies and records per-device refusals', async () => {
    const s = setup(2);
    await s.svc.savePolicy(s.m, alice, { policy_key: 'off', document: { enabled: false } });
    await expect(s.svc.requestRollout(s.m, alice, { policy_key: 'off' })).rejects.toThrow(/enabled": false/);
    await s.svc.savePolicy(s.m, alice, { policy_key: 'baseline', document: doc });
    const r = await s.svc.requestRollout(s.m, alice, { policy_key: 'baseline' });
    const rej = await s.svc.reject(s.m, carol, r.id, { note: 'no' });
    expect(rej.status).toBe('rejected');
    await expect(s.svc.approve(s.m, carol, r.id, {})).rejects.toBeInstanceOf(ConflictException);
    s.devices.push('DEV-REFUSED');
    const r2 = await s.svc.requestRollout(s.m, alice, { policy_key: 'baseline' });
    const d = await s.svc.approve(s.m, carol, r2.id, {});
    expect(d.dispatch_summary.refused).toEqual([{ device_id: 'DEV-REFUSED', reason: 'Device DEV-REFUSED has no active enrolled agent.' }]);
  });

  it('remove rollouts issue REMOVE_FIREWALL_POLICY without publishing', async () => {
    const s = setup(1);
    const r = await s.svc.requestRollout(s.m, alice, { action: 'remove', device_group: 'local-pilot' });
    expect(r.status).toBe('dispatched');
    expect(s.published).toHaveLength(0);
    expect(s.issued[0]).toMatchObject({ type: 'REMOVE_FIREWALL_POLICY', params: {} });
  });
});

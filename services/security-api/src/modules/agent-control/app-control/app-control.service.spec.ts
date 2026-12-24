import { BadRequestException, ConflictException } from '@nestjs/common';
import { capabilitiesFor } from '../../../common/auth/capabilities';
import { Principal } from '../../../common/auth/principal';
import { SelfApprovalError } from '../../../common/auth/separation-of-duties';
import { CommandRefusedError } from '../agent-command.service';
import { GuardRefusedError } from '../wire/guard-hooks';
import * as SQL from './app-control-sql';
import { sha256Hex } from './app-control-wire';
import { AppControlService } from './app-control.service';

const TENANT = '11111111-1111-4111-8111-111111111111';
const alice: Principal = { userId: 'alice', tenantId: TENANT, roles: ['PLATFORM_ADMIN'], capabilities: capabilitiesFor(['PLATFORM_ADMIN']) };
const carol: Principal = { userId: 'carol', tenantId: TENANT, roles: ['CISO'], capabilities: capabilitiesFor(['CISO']) };

/** In-memory stand-in for the two tables, the sequence and the device list. */
function setup(deviceCount: number) {
  const policies = new Map<string, any>();
  const rollouts: any[] = [];
  const devices = Array.from({ length: deviceCount }, (_, i) => `DEV-${String(i).padStart(16, '0')}`);
  const audit: any[] = [];
  const issued: any[] = [];
  const published: any[] = [];
  let seq = 0;
  let nextId = 1;
  let auditRows: any[] = [];
  const m = {
    query: async (sql: string, p: any[]) => {
      switch (sql) {
        case SQL.NEXT_COMPILE_SEQ_SQL: return [{ seq: String(++seq) }];
        case SQL.UPSERT_POLICY_SQL: {
          const prev = policies.get(p[1]);
          const row = { policy_key: p[1], name: p[2], description: p[3], mode: p[4], document: JSON.parse(p[5]), policy_version: p[6],
            base_xml: p[7], supplemental_xml: p[8], section_text: p[9], section_sha256: p[10], version: prev ? prev.version + 1 : 1 };
          policies.set(p[1], row);
          return [row];
        }
        case SQL.GET_POLICY_SQL: return policies.has(p[1]) ? [policies.get(p[1])] : [];
        case SQL.LIST_POLICIES_SQL: return [...policies.values()];
        case SQL.TARGET_DEVICES_SQL: return devices.map((device_id) => ({ device_id }));
        case SQL.INSERT_ROLLOUT_SQL: {
          const row = { id: `aaaaaaaa-aaaa-4aaa-8aaa-${String(nextId++).padStart(12, '0')}`, action: p[1], mode: p[2], policy_key: p[3],
            policy_version: p[4], device_group: p[5], section_text: p[6], section_sha256: p[7], target_devices: p[8], status: 'pending_approval',
            reason: p[9], requested_by: p[10], approved_by: null, agent_policy_version: null };
          rollouts.push(row);
          return [row];
        }
        case SQL.GET_ROLLOUT_SQL: return rollouts.filter((r) => r.id === p[1]);
        case SQL.APPROVE_ROLLOUT_SQL: {
          const r = rollouts.find((x) => x.id === p[1] && x.status === 'pending_approval' && !x.approved_by);
          if (!r) return [];
          if (p[2] === r.requested_by) throw new Error('violates check constraint app_control_rollout_sod_ck');
          r.approved_by = p[2];
          return [r];
        }
        case SQL.REJECT_ROLLOUT_SQL: {
          const r = rollouts.find((x) => x.id === p[1] && x.status === 'pending_approval');
          if (!r) return [];
          r.status = 'rejected';
          return [r];
        }
        case SQL.MARK_DISPATCHED_SQL: {
          const r = rollouts.find((x) => x.id === p[1]);
          // The migration's two-person CHECK.
          if (!r.approved_by && (r.target_devices > 5 || r.mode === 'enforce')) throw new Error('violates check constraint app_control_rollout_two_person_ck');
          Object.assign(r, { status: 'dispatched', agent_policy_version: p[2] ?? r.agent_policy_version, dispatch_summary: JSON.parse(p[3]), dispatched_at: new Date() });
          return [r];
        }
        case SQL.CURRENT_ROLLOUTS_SQL: {
          const out = new Map<string | null, any>();
          for (const r of rollouts.filter((x) => x.status === 'dispatched')) out.set(r.device_group ?? null, r);
          return [...out.values()];
        }
        case SQL.DEVICE_STATUS_SQL: return devices.map((device_id) => ({ device_id, device_group: null,
          status: { state: 'applied', policy_sha256: rollouts.at(-1)?.section_sha256, mode: 'audit', method: 'fixture' }, audits_24h: 3, blocks_24h: 0 }));
        case SQL.EVENTS_SQL: return [{ event_key: 'e1', device_id: devices[0], response_status: p[3] || 'detected', file_path: 'C:\\x.exe', raw_event: {} }];
        case SQL.AUDIT_ROWS_SQL: return auditRows;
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
      if (input.deviceId === 'DEV-PROTECTED') throw new GuardRefusedError('protected_device', 'Guardrail protected_device: DEV-PROTECTED is a protected asset');
      issued.push(input);
      return { id: `cmd-${issued.length}` };
    }),
  };
  const auditSvc = { append: jest.fn(async (_m: any, e: any) => { audit.push(e); }) };
  const svc = new AppControlService(auditSvc as any, policiesSvc as any, commands as any);
  return { svc, m: m as any, policies, rollouts, devices, audit, issued, published, setAuditRows: (r: any[]) => { auditRows = r; } };
}

const auditDoc = { mode: 'audit', allow: { hashes: [{ id: 'tool', sha256: '12'.repeat(32), file_name: 'tool.exe' }] } };

describe('App Control service (decision 17)', () => {
  it('saves typed rules, compiles them, versions and audits; refuses XML or bad rules', async () => {
    const s = setup(1);
    const r1 = await s.svc.savePolicy(s.m, alice, 'pilot', { name: 'Pilot', document: auditDoc });
    expect(r1.version).toBe(1);
    const row = s.policies.get('pilot');
    expect(row.section_sha256).toBe(sha256Hex(row.section_text));
    const section = JSON.parse(row.section_text);
    expect(section).toMatchObject({ enabled: true, mode: 'audit', policy_key: 'pilot', policy_version: '10.0.1.0' });
    expect(section.base_xml).toContain('Enabled:Audit Mode');
    expect(section.supplemental_xml).toContain('ID_ALLOW_H_TOOL');
    const r2 = await s.svc.savePolicy(s.m, alice, 'pilot', { document: { ...auditDoc, mode: 'enforce' } });
    expect(r2.version).toBe(2);
    expect(JSON.parse(s.policies.get('pilot').section_text).policy_version).toBe('10.0.2.0');
    expect(s.audit.filter((a) => a.action === 'app_control.policy_saved')).toHaveLength(2);
    await expect(s.svc.savePolicy(s.m, alice, 'pilot', { document: { mode: 'audit', base_xml: '<SiPolicy/>' } })).rejects.toBeInstanceOf(BadRequestException);
    await expect(s.svc.savePolicy(s.m, alice, 'pilot', { xml: '<SiPolicy/>' })).rejects.toBeInstanceOf(BadRequestException);
    await expect(s.svc.savePolicy(s.m, alice, 'Bad Key', { document: auditDoc })).rejects.toBeInstanceOf(BadRequestException);
    const compiled = await s.svc.compiled(s.m, TENANT, 'pilot');
    expect(compiled.base_xml).toContain('<SiPolicy');
  });

  it('audit on up to five devices: published and issued at once, bound to hash and mode', async () => {
    const s = setup(2);
    await s.svc.savePolicy(s.m, alice, 'pilot', { document: auditDoc });
    const r = await s.svc.requestRollout(s.m, alice, { policy_key: 'pilot', device_group: 'local-pilot', reason: 'pilot' });
    expect(r.status).toBe('dispatched');
    expect(r.needs_approval).toBe(false);
    const row = s.policies.get('pilot');
    expect(s.published[0].sections.appcontrol).toBe(row.section_text);
    expect(s.published[0].sections.respond).toBe('{"allow_hosts":["10.0.0.1"]}');
    expect(s.issued).toEqual(s.devices.map((d) => expect.objectContaining({ deviceId: d, type: 'APPLY_APP_CONTROL_POLICY',
      params: { policySha256: row.section_sha256, mode: 'audit' }, approvalRef: r.id })));
  });

  it('enforce always waits for a different person, even for one device; protected devices are listed as refused', async () => {
    const s = setup(1);
    await s.svc.savePolicy(s.m, alice, 'pilot', { document: { ...auditDoc, mode: 'enforce' } });
    const r = await s.svc.requestRollout(s.m, alice, { policy_key: 'pilot' });
    expect(r).toMatchObject({ status: 'pending_approval', needs_approval: true, mode: 'enforce' });
    await expect(s.svc.dispatch(s.m, TENANT, 'alice', r.id)).rejects.toBeInstanceOf(ConflictException);
    await expect(s.svc.approve(s.m, alice, r.id, {})).rejects.toBeInstanceOf(SelfApprovalError);
    s.devices.push('DEV-PROTECTED', 'DEV-REFUSED');
    const done = await s.svc.approve(s.m, carol, r.id, { note: 'CHG-2' });
    expect(done.status).toBe('dispatched');
    expect(s.issued.map((i) => i.params.mode)).toEqual(['enforce']);
    expect(done.dispatch_summary.refused.map((x: any) => x.device_id)).toEqual(['DEV-PROTECTED', 'DEV-REFUSED']);
    expect(s.audit.map((a) => a.action)).toEqual(expect.arrayContaining(['app_control.rollout_requested', 'app_control.rollout_approved',
      'app_control.rollout_dispatched']));
  });

  it('audit to more than five devices needs approval; remove issues REMOVE without publishing; reject', async () => {
    const s = setup(6);
    await s.svc.savePolicy(s.m, alice, 'pilot', { document: auditDoc });
    const r = await s.svc.requestRollout(s.m, alice, { policy_key: 'pilot' });
    expect(r.needs_approval).toBe(true);
    expect((await s.svc.reject(s.m, carol, r.id, {})).status).toBe('rejected');
    const s1 = setup(1);
    const rm = await s1.svc.requestRollout(s1.m, alice, { action: 'remove' });
    expect(rm.status).toBe('dispatched');
    expect(s1.published).toHaveLength(0);
    expect(s1.issued[0]).toMatchObject({ type: 'REMOVE_APP_CONTROL_POLICY', params: {} });
    await expect(s1.svc.requestRollout(s1.m, alice, { action: 'run' })).rejects.toBeInstanceOf(BadRequestException);
  });

  it('device status, events with outcome, suggestions and accepting them into a new policy version', async () => {
    const s = setup(1);
    await s.svc.savePolicy(s.m, alice, 'pilot', { document: auditDoc });
    await s.svc.requestRollout(s.m, alice, { policy_key: 'pilot' });
    const st = await s.svc.deviceStatus(s.m, TENANT);
    expect(st[0]).toMatchObject({ state: 'in_sync', mode: 'audit', audits_24h: 3, blocks_24h: 0 });
    const ev = await s.svc.events(s.m, TENANT, { mode: 'enforce' });
    expect(ev[0]).toMatchObject({ response_status: 'blocked', outcome: 'blocked' });
    await expect(s.svc.events(s.m, TENANT, { mode: 'bogus' })).rejects.toBeInstanceOf(BadRequestException);
    s.setAuditRows([
      { device_id: s.devices[0], file_path: 'C:\\Users\\a\\Downloads\\contoso-tool.exe',
        raw_event: { original_file_name: 'contoso-tool.exe', sha256_authenticode: 'ab'.repeat(32),
          signers: [{ publisher_cn: 'Contoso Tools Ltd', issuer_cn: 'Contoso CA', issuer_tbs_sha256: 'cd'.repeat(32) }] } },
      { device_id: s.devices[0], file_path: 'C:\\x\\unsigned.exe', raw_event: { original_file_name: 'unsigned.exe', sha256_authenticode: '77'.repeat(32) } },
    ]);
    const sug = await s.svc.suggestions(s.m, TENANT, { policy_key: 'pilot' });
    expect(sug.items.map((x) => x.kind)).toEqual(['publisher', 'hash']);
    const saved = await s.svc.acceptSuggestions(s.m, alice, 'pilot', { keys: sug.items.map((x) => x.key) });
    expect(saved.version).toBe(2);
    const doc = s.policies.get('pilot').document;
    expect(doc.allow.publishers[0]).toMatchObject({ publisher_cn: 'Contoso Tools Ltd', file_name: 'contoso-tool.exe' });
    expect(doc.allow.hashes.map((h: any) => h.sha256)).toEqual(['12'.repeat(32), '77'.repeat(32)]);
    expect(s.audit.at(-1)).toMatchObject({ action: 'app_control.suggestions_accepted' });
    await expect(s.svc.acceptSuggestions(s.m, alice, 'pilot', { keys: ['0000000000000000'] })).rejects.toBeInstanceOf(ConflictException);
    await expect(s.svc.acceptSuggestions(s.m, alice, 'pilot', { keys: [] })).rejects.toBeInstanceOf(BadRequestException);
  });
});

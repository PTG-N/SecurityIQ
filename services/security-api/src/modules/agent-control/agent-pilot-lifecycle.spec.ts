import { generateKeyPairSync } from 'crypto';
import { AgentCommandService, toWireCommand } from './agent-command.service';
import { AgentControlAdminController } from './agent-control-admin.controller';
import { AgentPolicyService } from './agent-policy.service';
import { AgentSessionService } from './agent-session.service';
import { AgentWakeupService } from './agent-wakeup.service';
import { loadAgentControlConfig } from './agent-control.config';
import { noRotation } from './keys/testing';
import { commandSigningBytes } from './wire/canonical';
import { rawPublicKey, signEd25519, verifyEd25519 } from './wire/ed25519';
import { REVERSAL_TYPES, planReversal } from './wire/reversal';
import { TARGET_POLICY_SQL, TARGETED_DEVICES_SQL, parsePolicyGroup, policyIsNewer } from './wire/policy-target';
import { CLOSE_REVOKED_DEVICE_COMMANDS_SQL } from './wire/queue';
import { DEVICE_ISOLATION_SQL } from './wire/isolation';

/**
 * Round 11: the pilot device lifecycle walked against the code —
 * fleet token → enrol (device group) → group policy → events → ISOLATE
 * through the gates → RELEASE → revoke → re-enrol. These specs cover the
 * gaps found on that walk: policy per device group, releasing isolation
 * (no server path existed), and what a revoke leaves behind.
 */

const TENANT = '11111111-1111-4111-8111-111111111111';
const DEVICE = 'DEV-0123456789ABCDEF';
const GATE = '22222222-2222-4222-8222-222222222222';
const ACTION_ID = '33333333-3333-4333-8333-333333333333';
const ORIGINAL_CMD = '44444444-4444-4444-8444-444444444444';

// ── Policy per device group ─────────────────────────────────────────────────

describe('policy per device group', () => {
  it('accepts a group name or nothing (tenant default), refuses anything else', () => {
    expect(parsePolicyGroup(undefined)).toBe(null);
    expect(parsePolicyGroup('')).toBe(null);
    expect(parsePolicyGroup('pilot-linux')).toBe('pilot-linux');
    for (const bad of ['Pilot', '../x', 'a b', 7, {}, 'x'.repeat(65)]) expect(() => parsePolicyGroup(bad)).toThrow(/device_group/);
  });

  it('the target SQL prefers the group policy and falls back to the default', () => {
    expect(TARGET_POLICY_SQL).toMatch(/device_group IS NULL OR device_group = \$2::text/);
    expect(TARGET_POLICY_SQL).toMatch(/ORDER BY \(device_group IS NOT NULL\) DESC, version DESC/);
    expect(TARGETED_DEVICES_SQL).toMatch(/status = 'active'/);
  });

  it('sends only a higher version than the device applied', () => {
    expect(policyIsNewer('5', '4')).toBe(true);
    expect(policyIsNewer('5', '5')).toBe(false);
    expect(policyIsNewer('3', '5')).toBe(false);
    expect(policyIsNewer('1', null)).toBe(true);
    expect(policyIsNewer(null, null)).toBe(false);
  });

  function policyService() {
    const { privateKey } = generateKeyPairSync('ed25519');
    const keys = noRotation({ signerFor: async () => ({ algorithm: 'Ed25519', publicKeyBytes: () => rawPublicKey(privateKey),
      sign: async (b: Buffer) => signEd25519(privateKey, b) }) });
    const audit = { append: jest.fn(async () => ({})) };
    return { service: new AgentPolicyService(keys as any, audit as any), audit };
  }

  it('publishes a group policy: stored with its group, audited, version from the one tenant sequence', async () => {
    const { service, audit } = policyService();
    const inserted: any[] = [];
    const m: any = {
      query: async (sql: string) => (sql.includes('MAX(version)') ? [{ next: 7 }] : []),
      create: (_e: any, v: any) => ({ ...v }), insert: async (_e: any, v: any) => { inserted.push(v); },
    };
    const p = await service.publish(m, TENANT, 'op', { posture: { interval_minutes: 30 } }, 'pilot-linux');
    expect(p).toMatchObject({ version: '7', deviceGroup: 'pilot-linux' });
    expect(inserted[0]).toMatchObject({ deviceGroup: 'pilot-linux', version: '7' });
    expect(audit.append).toHaveBeenCalledWith(m, expect.objectContaining({ action: 'agent.policy_published',
      payload: expect.objectContaining({ deviceGroup: 'pilot-linux' }) }));
    const d = await service.publish(m, TENANT, 'op', { posture: {} });
    expect(d.deviceGroup).toBe(null);
    await expect(service.publish(m, TENANT, 'op', { posture: {} }, 'Bad Group')).rejects.toMatchObject({ status: 400 });
  });

  it('targetFor passes the device group to the SQL and maps the row', async () => {
    const { service } = policyService();
    const calls: any[] = [];
    const m: any = { query: async (sql: string, params: any[]) => { calls.push({ sql, params });
      return [{ id: 'p', tenant_id: TENANT, version: '9', sections: '{"posture":"{}"}', signature: 's', device_group: 'g1', created_by: 'op' }]; } };
    const p = await service.targetFor(m, TENANT, 'g1');
    expect(calls[0]).toMatchObject({ sql: TARGET_POLICY_SQL, params: [TENANT, 'g1'] });
    expect(p).toMatchObject({ version: '9', deviceGroup: 'g1', sections: { posture: '{}' }, signature: 's' });
    await service.targetFor({ query: async (_s: string, params: any[]) => { calls.push({ params }); return []; } } as any, TENANT, undefined);
    expect(calls[1].params).toEqual([TENANT, null]);
  });

  it('the session sends the policy of the device\'s group', async () => {
    const config = loadAgentControlConfig({ NODE_ENV: 'test' });
    const targetFor = jest.fn(async () => ({ version: '12', sections: {}, signature: 'c2ln' }));
    const policies: any = { targetFor, toWireForDevice: async (_m: any, p: any) => ({ version: String(p.version), sections: {}, signature: 'c2ln' }) };
    const hb: any = { id: 'hb', policyVersionApplied: '11' };
    const m: any = {
      findOne: async (e: any) => (e?.name === 'DeviceAgent' ? { deviceGroup: 'pilot-win', platform: 'windows' } : null),
      findOneOrFail: async () => hb, update: async () => ({ affected: 1 }),
      createQueryBuilder: () => ({ insert: () => ({ into: () => ({ values: () => ({ orIgnore: () => ({ execute: async () => ({}) }) }) }) }) }),
    };
    const commands: any = { takeDeliverable: async () => [] };
    const session = new AgentSessionService({} as any, config, commands, policies, new AgentWakeupService(), { append: async () => ({}) } as any);
    const msgs = await session.collect(m, { tenantId: TENANT, deviceId: DEVICE, platform: 'windows' } as any);
    expect(targetFor).toHaveBeenCalledWith(m, TENANT, 'pilot-win');
    expect(msgs).toEqual([{ policy: { version: '12', sections: {}, signature: 'c2ln' } }]);
  });
});

// ── Releasing isolation (reversals) ─────────────────────────────────────────

const isolateAction = { id: ACTION_ID, actionKey: 'RESP-ISO', actionType: 'ISOLATE_ENDPOINT', targetType: 'endpoint', targetId: DEVICE,
  mode: 'edr_delegate', status: 'completed', tenantId: TENANT };
const isolateCommand = { id: ORIGINAL_CMD, type: 'ISOLATE_ENDPOINT', deviceId: DEVICE, status: 'succeeded', deliveredAt: new Date(),
  params: {}, result: { status: 'succeeded' }, approvalRef: GATE, issuedAt: new Date(Date.now() - 60_000) };

describe('planReversal', () => {
  const base = { deviceId: DEVICE, action: isolateAction, command: isolateCommand };

  it('knows the four reversals', () => {
    expect([...REVERSAL_TYPES].sort()).toEqual(['RELEASE_ISOLATION', 'RESTORE_FILE', 'UNBLOCK_HASH', 'UNBLOCK_PROCESS']);
  });

  it('plans RELEASE_ISOLATION for a delivered ISOLATE_ENDPOINT, with no parameters', () => {
    expect(planReversal(base)).toEqual({ ok: true, type: 'RELEASE_ISOLATION', params: {}, originalType: 'ISOLATE_ENDPOINT' });
    // An expired-after-delivery or failed isolation may still have changed the device.
    expect(planReversal({ ...base, command: { ...isolateCommand, status: 'expired' } })).toMatchObject({ ok: true });
  });

  it('takes the parameters from the original, never from the caller', () => {
    expect(planReversal({ ...base, action: { ...isolateAction, actionType: 'BLOCK_HASH' },
      command: { ...isolateCommand, type: 'BLOCK_HASH', params: { sha256: 'ab'.repeat(32), expiresAt: '9' } } }))
      .toEqual({ ok: true, type: 'UNBLOCK_HASH', params: { sha256: 'ab'.repeat(32) }, originalType: 'BLOCK_HASH' });
    expect(planReversal({ ...base, action: { ...isolateAction, actionType: 'BLOCK_PROCESS' },
      command: { ...isolateCommand, type: 'BLOCK_PROCESS', params: { processName: 'evil.exe' } } }))
      .toMatchObject({ ok: true, type: 'UNBLOCK_PROCESS', params: { processName: 'evil.exe' } });
    expect(planReversal({ ...base, action: { ...isolateAction, actionType: 'QUARANTINE_FILE' },
      command: { ...isolateCommand, type: 'QUARANTINE_FILE', params: { path: 'C:\\x' }, result: { output: { quarantineId: 'q-1' } } } }))
      .toMatchObject({ ok: true, type: 'RESTORE_FILE', params: { quarantineId: 'q-1' } });
    expect(planReversal({ ...base, action: { ...isolateAction, actionType: 'QUARANTINE_FILE' },
      command: { ...isolateCommand, type: 'QUARANTINE_FILE', params: {}, result: { status: 'succeeded' } } }))
      .toMatchObject({ ok: false, status: 409 });
  });

  it('refuses what cannot or need not be reversed', () => {
    expect(planReversal({ ...base, action: null })).toMatchObject({ ok: false, status: 404 });
    expect(planReversal({ ...base, action: { ...isolateAction, targetId: 'DEV-FFFFFFFFFFFFFFFF' } })).toMatchObject({ ok: false, status: 400 });
    expect(planReversal({ ...base, action: { ...isolateAction, actionType: 'TERMINATE_PROCESS' } })).toMatchObject({ ok: false, status: 400 });
    expect(planReversal({ ...base, action: { ...isolateAction, actionType: 'ENABLE_FIREWALL' } })).toMatchObject({ ok: false, status: 400 });
    expect(planReversal({ ...base, action: { ...isolateAction, mode: 'mdm_delegate' } })).toMatchObject({ ok: false, status: 400 });
    expect(planReversal({ ...base, command: null })).toMatchObject({ ok: false, status: 409 });
    expect(planReversal({ ...base, command: { ...isolateCommand, deliveredAt: null, status: 'expired' } })).toMatchObject({ ok: false, status: 409 });
    expect(planReversal({ ...base, command: { ...isolateCommand, status: 'rejected' } })).toMatchObject({ ok: false, status: 409 });
    expect(planReversal({ ...base, command: { ...isolateCommand, status: 'unsupported' } })).toMatchObject({ ok: false, status: 409 });
    expect(planReversal({ ...base, command: { ...isolateCommand, approvalRef: '' } })).toMatchObject({ ok: false, status: 409 });
  });
});

function reversalHarness(opts: { action?: any; command?: any; newer?: any; open?: any; heartbeat?: any; agent?: any } = {}) {
  const config = loadAgentControlConfig({ NODE_ENV: 'test' });
  const { privateKey } = generateKeyPairSync('ed25519');
  const pub = rawPublicKey(privateKey);
  const keys = noRotation({ signerFor: jest.fn(async () => ({ algorithm: 'Ed25519', publicKeyBytes: () => pub,
    sign: async (b: Buffer) => signEd25519(privateKey, b) })) });
  const audit = { append: jest.fn(async () => ({})) };
  const service = new AgentCommandService({} as any, config, keys as any, audit as any, new AgentWakeupService(), { isBound: false } as any);
  const inserted: any[] = [];
  const queries: Array<{ sql: string; params: any[] }> = [];
  const heartbeat = opts.heartbeat === undefined
    ? { receivedAt: new Date(), moduleHealth: [{ module: 'respond', state: 'healthy' }], supportedCommands: ['RELEASE_ISOLATION', 'ISOLATE_ENDPOINT'] }
    : opts.heartbeat;
  const m: any = {
    inserted, queries,
    create: (_e: any, v: any) => ({ ...v }),
    insert: async (_e: any, v: any) => { inserted.push(v); },
    findOne: async (e: any) => {
      switch (e?.name) {
        case 'ResponseAction': return opts.action === undefined ? isolateAction : opts.action;
        case 'AgentCommand': return opts.command === undefined ? isolateCommand : opts.command;
        case 'AgentHeartbeat': return heartbeat;
        case 'DeviceAgent': return opts.agent === undefined ? { tenantId: TENANT, deviceId: DEVICE, status: 'active', platform: 'windows' } : opts.agent;
        default: return null;
      }
    },
    query: async (sql: string, params: any[] = []) => {
      queries.push({ sql, params });
      if (sql.includes('n.issued_at > o.issued_at')) return opts.newer ? [opts.newer] : [];
      if (sql.includes("status IN ('queued', 'delivered', 'accepted', 'succeeded')")) return opts.open ? [opts.open] : [];
      // Any approval lookup or spend would be a bug in the reversal path.
      if (sql.includes('decision_gate_evaluation') || sql.includes('agent_approval_use')) throw new Error(`unexpected approval query: ${sql.slice(0, 60)}`);
      return [];
    },
  };
  return { service, m, audit, pub, keys };
}

describe('AgentCommandService.issueReversal (release isolation)', () => {
  const input = { tenantId: TENANT, deviceId: DEVICE, responseActionKey: 'RESP-ISO', reason: 'false positive, confirmed with the user', actor: 'op-2' };

  it('issues a signed RELEASE_ISOLATION carrying the original approval, without spending or looking up a new approval', async () => {
    const { service, m, audit, pub } = reversalHarness();
    const r = await service.issueReversal(m, input);
    expect(r.command).toMatchObject({ type: 'RELEASE_ISOLATION', deviceId: DEVICE, params: {}, approvalRef: GATE, responseActionId: null, status: 'queued' });
    expect(r.originalCommandId).toBe(ORIGINAL_CMD);
    const wire = toWireCommand(r.command);
    const bytes = commandSigningBytes({ id: wire.id, type: wire.type, device_id: wire.device_id, approval_ref: wire.approval_ref,
      issued_at: Date.parse(wire.issued_at) / 1000, expires_at: Date.parse(wire.expires_at) / 1000, params: wire.params });
    expect(verifyEd25519(pub, bytes, Buffer.from(wire.signature, 'base64'))).toBe(true);
    expect(m.inserted).toHaveLength(1);
    expect(audit.append).toHaveBeenCalledWith(m, expect.objectContaining({ action: 'agent.reversal_issued', targetId: 'RESP-ISO',
      payload: expect.objectContaining({ reversalType: 'RELEASE_ISOLATION', originalCommandId: ORIGINAL_CMD, reason: input.reason }) }));
    // The supersede check looked for any newer isolation (no key parameter).
    const newer = m.queries.find((q: any) => q.sql.includes('n.issued_at > o.issued_at'));
    expect(newer.params).toEqual([TENANT, DEVICE, 'ISOLATE_ENDPOINT', ORIGINAL_CMD, '', '']);
  });

  it('requires a reason and an action key', async () => {
    const { service, m } = reversalHarness();
    await expect(service.issueReversal(m, { ...input, reason: '  ' })).rejects.toMatchObject({ status: 400 });
    await expect(service.issueReversal(m, { ...input, responseActionKey: '' })).rejects.toMatchObject({ status: 400 });
  });

  it('refuses an unknown action (404), and an action of another device (400)', async () => {
    await expect(reversalHarness({ action: null }).service.issueReversal(reversalHarness({ action: null }).m, input)).rejects.toMatchObject({ status: 404 });
    const h = reversalHarness({ action: { ...isolateAction, targetId: 'DEV-FFFFFFFFFFFFFFFF' } });
    await expect(h.service.issueReversal(h.m, input)).rejects.toMatchObject({ status: 400 });
  });

  it('refuses a second release of the same isolation while one is open or done (409)', async () => {
    const h = reversalHarness({ open: { id: 'r1', status: 'delivered' } });
    await expect(h.service.issueReversal(h.m, input)).rejects.toMatchObject({ status: 409 });
    expect(h.m.inserted).toHaveLength(0);
  });

  it('refuses releasing an older isolation when a newer one is in force (409)', async () => {
    const h = reversalHarness({ newer: { id: 'n1', response_action_id: 'a2' } });
    await expect(h.service.issueReversal(h.m, input)).rejects.toMatchObject({ status: 409 });
  });

  it('refuses when the agent cannot take it now: stale heartbeat, respond unhealthy, revoked (409, no fallback)', async () => {
    for (const heartbeat of [
      { receivedAt: new Date(Date.now() - 3600_000), moduleHealth: [{ module: 'respond', state: 'healthy' }], supportedCommands: ['RELEASE_ISOLATION'] },
      { receivedAt: new Date(), moduleHealth: [{ module: 'respond', state: 'degraded' }], supportedCommands: ['RELEASE_ISOLATION'] },
      { receivedAt: new Date(), moduleHealth: [{ module: 'respond', state: 'healthy' }], supportedCommands: ['ISOLATE_ENDPOINT'] },
    ]) {
      const h = reversalHarness({ heartbeat });
      await expect(h.service.issueReversal(h.m, input)).rejects.toMatchObject({ status: 409 });
    }
    const revoked = reversalHarness({ agent: { tenantId: TENANT, deviceId: DEVICE, status: 'revoked', platform: 'windows' } });
    await expect(revoked.service.issueReversal(revoked.m, input)).rejects.toMatchObject({ status: 409 });
  });

  it('issue() never treats an ordinary command as a reversal', async () => {
    const h = reversalHarness();
    await expect(h.service.issue(h.m, { tenantId: TENANT, deviceId: DEVICE, type: 'ISOLATE_ENDPOINT', params: {}, approvalRef: GATE, actor: 'x' },
      { reversal: true })).rejects.toThrow(/not a reversal/);
    // And a reversal outside issueReversal still needs a gate approval.
    await expect(h.service.issue(h.m, { tenantId: TENANT, deviceId: DEVICE, type: 'RELEASE_ISOLATION', params: {}, approvalRef: '', actor: 'x' }))
      .rejects.toThrow(/approval/);
  });

  it('the admin route passes body values through and returns the queued command', async () => {
    const commands = { issueReversal: jest.fn(async () => ({ command: { ...isolateCommand, id: 'c-rel', type: 'RELEASE_ISOLATION', status: 'queued',
      issuedAt: new Date(1765195200_000), expiresAt: new Date(1765195500_000), signature: 's' }, originalActionId: ACTION_ID, originalCommandId: ORIGINAL_CMD })) };
    const controller = new AgentControlAdminController({ manager: {} } as any, {} as any, commands as any, {} as any, {} as any, {} as any,
      loadAgentControlConfig({ NODE_ENV: 'test' }));
    const res = await controller.reverseAction({ tenantId: TENANT, userId: 'op-2' } as any, DEVICE,
      { response_action_key: 'RESP-ISO', reason: 'fp' });
    expect(commands.issueReversal).toHaveBeenCalledWith({}, expect.objectContaining({ tenantId: TENANT, deviceId: DEVICE, responseActionKey: 'RESP-ISO', reason: 'fp', actor: 'op-2' }));
    expect(res).toMatchObject({ id: 'c-rel', type: 'RELEASE_ISOLATION', status: 'queued', reverses: { response_action_key: 'RESP-ISO', command_id: ORIGINAL_CMD } });
  });
});

// ── Revoke leaves nothing pending ───────────────────────────────────────────

describe('device revoke closes what can no longer finish', () => {
  it('the SQL closes queued/delivered as expired and accepted as failed, for that device only', () => {
    expect(CLOSE_REVOKED_DEVICE_COMMANDS_SQL).toMatch(/WHERE tenant_id = \$1 AND device_id = \$2 AND status IN \('queued', 'delivered', 'accepted'\)/);
    expect(CLOSE_REVOKED_DEVICE_COMMANDS_SQL).toMatch(/WHEN status = 'accepted' THEN 'failed' ELSE 'expired'/);
  });

  it('closeForRevokedDevice audits each command and fails the response action waiting on it', async () => {
    const config = loadAgentControlConfig({ NODE_ENV: 'test' });
    const audit = { append: jest.fn(async () => ({})) };
    const service = new AgentCommandService({} as any, config, {} as any, audit as any, new AgentWakeupService(), { isBound: false } as any);
    const saved: any[] = [];
    const action = { id: ACTION_ID, actionKey: 'RESP-ISO', status: 'executing', tenantId: TENANT, actionType: 'ISOLATE_ENDPOINT', targetId: DEVICE, outcome: {} };
    const m: any = {
      query: async (sql: string) => (sql === CLOSE_REVOKED_DEVICE_COMMANDS_SQL
        ? [[{ id: 'c1', type: 'ISOLATE_ENDPOINT', status: 'expired', response_action_id: ACTION_ID },
            { id: 'c2', type: 'REFRESH_POLICY', status: 'expired', response_action_id: null }], 2] : []),
      findOne: async (e: any) => (e?.name === 'ResponseAction' ? action : null),
      save: async (e: any, v: any) => { saved.push({ e: e?.name, v }); return v; },
      create: (_e: any, v: any) => ({ ...v }),
    };
    const r = await service.closeForRevokedDevice(m, TENANT, DEVICE);
    expect(r).toEqual({ closed: 2, responseActions: 1 });
    expect(action.status).toBe('failed');
    expect((action as any).outcome.detail).toMatch(/revoked before the agent reported a result.*unknown/);
    expect(audit.append).toHaveBeenCalledWith(m, expect.objectContaining({ action: 'agent.command_closed_device_revoked', targetId: 'c1' }));
    expect(audit.append).toHaveBeenCalledWith(m, expect.objectContaining({ action: 'response.failed', targetId: 'RESP-ISO' }));
  });

  it('the revoke route closes commands and warns when the device is isolated (heartbeat report, else command history)', async () => {
    const enrolment = { revokeDevice: jest.fn(async () => ({ certificates: 1 })) };
    const commands = { closeForRevokedDevice: jest.fn(async () => ({ closed: 3, responseActions: 1 })) };
    let row: any = { isolated: true, isolation_source: 'heartbeat', isolated_since: new Date('2026-12-11T09:30:00Z'), isolation_method: 'nft' };
    const queries: any[] = [];
    const manager: any = { query: async (sql: string, params: any[]) => { queries.push({ sql, params }); return row ? [row] : []; } };
    const controller = new AgentControlAdminController({ manager } as any, enrolment as any, commands as any, {} as any, {} as any, {} as any,
      loadAgentControlConfig({ NODE_ENV: 'test' }));
    const revoke = () => controller.revokeDevice({ tenantId: TENANT, userId: 'admin' } as any, DEVICE, { reason: 'stolen' });
    const res = await revoke();
    expect(commands.closeForRevokedDevice).toHaveBeenCalledWith(manager, TENANT, DEVICE);
    expect(queries[0].sql).toBe(DEVICE_ISOLATION_SQL);
    expect(queries[0].params).toEqual([TENANT, DEVICE]);
    expect(res).toMatchObject({ revoked: true, certificates_revoked: 1, commands_closed: 3, response_actions_failed: 1, last_reported_isolated: true,
      isolation: { isolated: true, source: 'heartbeat', since: '2026-12-11T09:30:00.000Z', method: 'nft' } });
    expect((res as any).warning).toMatch(/last reported itself ISOLATED.*RELEASE_ISOLATION/);
    // An agent that does not report isolation: the newest isolate command decides.
    row = { isolated: true, isolation_source: 'commands', isolated_since: '2026-12-11T09:00:00.000Z', isolation_method: null };
    const derived = await revoke();
    expect(derived).toMatchObject({ last_reported_isolated: true, isolation: { source: 'commands', method: null } });
    expect((derived as any).warning).toMatch(/succeeded ISOLATE_ENDPOINT.*RELEASE_ISOLATION/);
    row = { isolated: false, isolation_source: 'heartbeat', isolated_since: null, isolation_method: null };
    expect((await revoke()).warning).toBe(undefined);
    row = null;
    expect(await revoke()).toMatchObject({ last_reported_isolated: false, isolation: { isolated: false, source: null } });
  });
});

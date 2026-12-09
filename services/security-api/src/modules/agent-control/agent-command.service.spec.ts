import { generateKeyPairSync } from 'crypto';
import { AgentCommandService, CommandRefusedError, toWireCommand } from './agent-command.service';
import { AgentWakeupService } from './agent-wakeup.service';
import { loadAgentControlConfig } from './agent-control.config';
import { CommandKeyUnavailableError } from './keys/command-key.service';
import { commandSigningBytes } from './wire/canonical';
import { rawPublicKey, signEd25519, verifyEd25519 } from './wire/ed25519';

const TENANT = '11111111-1111-4111-8111-111111111111';
const DEVICE = 'DEV-0123456789ABCDEF';
const GATE = '22222222-2222-4222-8222-222222222222';

function keyPair() {
  const { privateKey } = generateKeyPairSync('ed25519');
  return { privateKey, pub: rawPublicKey(privateKey) };
}

/**
 * A fake EntityManager: just enough of TypeORM for the service's queries.
 * Entities are matched by constructor name so the spec does not depend on
 * TypeORM metadata.
 */
function fakeManager(opts: {
  agent?: any; heartbeat?: any; gates?: any[]; passedGate?: boolean; action?: any;
} = {}) {
  const inserted: any[] = [];
  const updated: any[] = [];
  const saved: any[] = [];
  const queries: string[] = [];
  const manager: any = {
    inserted, updated, saved, queries,
    create: (_e: any, v: any) => ({ ...v }),
    insert: async (_e: any, v: any) => { inserted.push(v); },
    update: async (e: any, where: any, v: any) => { updated.push({ entity: e?.name, where, v }); return { affected: 1 }; },
    save: async (e: any, v: any) => { saved.push({ entity: e?.name, v }); return v; },
    findOne: async (e: any) => {
      switch (e?.name) {
        case 'DeviceAgent': return opts.agent ?? null;
        case 'AgentHeartbeat': return opts.heartbeat ?? null;
        case 'ResponseAction': return opts.action ?? null;
        case 'AgentCommand': return manager.command ?? null;
        default: return null;
      }
    },
    query: async (sql: string, params: unknown[] = []) => {
      queries.push(sql);
      if (sql.includes('response_action_id = $3 AND passed')) {
        // Explicit approval check: a passed evaluation of THIS action.
        const hit = (opts.gates ?? []).find((g: any) => g.id === params[0] && g.passed
          && (g.responseActionId ?? params[2]) === params[2]);
        return hit ? [{ id: hit.id }] : [];
      }
      if (sql.includes('FROM decision_gate_evaluation WHERE id')) return opts.passedGate === false ? [] : [{ '?column?': 1 }];
      if (sql.includes('FROM decision_gate_evaluation')) return opts.gates ?? [];
      if (sql.includes('UPDATE agent_command')) return [manager.expired ?? [], (manager.expired ?? []).length];
      return [];
    },
  };
  return manager;
}

function build(opts: { signer?: any; config?: Record<string, string> } = {}) {
  const config = loadAgentControlConfig({ NODE_ENV: 'test', ...(opts.config ?? {}) });
  const kp = keyPair();
  const keys = {
    signerFor: jest.fn(async () => opts.signer ?? ({
      algorithm: 'Ed25519', publicKeyBytes: () => kp.pub,
      sign: async (b: Buffer) => signEd25519(kp.privateKey, b),
    })),
  };
  const audit = { append: jest.fn(async () => ({})) };
  const wakeup = new AgentWakeupService();
  const ctx: any = { isBound: false, tenantId: undefined, manager: undefined };
  const dataSource: any = {};
  const service = new AgentCommandService(dataSource, config, keys as any, audit as any, wakeup, ctx);
  return { service, keys, audit, wakeup, ctx, dataSource, pub: kp.pub };
}

const activeAgent = { tenantId: TENANT, deviceId: DEVICE, status: 'active', platform: 'windows' };

describe('AgentCommandService.issue', () => {
  it('signs exactly the canonical bytes, with a ≤15 min lifetime, and audits', async () => {
    const { service, audit, pub } = build();
    const m = fakeManager({ agent: activeAgent });
    const cmd = await service.issue(m, {
      tenantId: TENANT, deviceId: DEVICE, type: 'QUARANTINE_FILE',
      params: { path: 'C:\\Users\\x\\évil.exe', sha256: 'ab'.repeat(32) }, approvalRef: GATE, actor: 'dispatcher',
    });
    const wire = toWireCommand(cmd);
    const bytes = commandSigningBytes({
      id: wire.id, type: wire.type, device_id: wire.device_id, approval_ref: wire.approval_ref,
      issued_at: Date.parse(wire.issued_at) / 1000, expires_at: Date.parse(wire.expires_at) / 1000, params: wire.params,
    });
    expect(verifyEd25519(pub, bytes, Buffer.from(wire.signature, 'base64'))).toBe(true);
    expect(wire.issued_at).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    expect(Date.parse(wire.expires_at) - Date.parse(wire.issued_at)).toBeLessThanOrEqual(15 * 60_000);
    expect(m.inserted).toHaveLength(1);
    expect(m.inserted[0].status).toBe('queued');
    expect(audit.append).toHaveBeenCalledWith(m, expect.objectContaining({ action: 'agent.command_issued', targetId: cmd.id }));
  });

  it.each([
    [{ type: 'RUN_COMMAND' }, /not in the agent command catalogue/],
    [{ type: 'ENABLE_FIREWALL' }, /not in the agent command catalogue/],
    [{ type: 'ISOLATE_ENDPOINT', params: { cmd: 'whoami' } }, /undeclared parameter/],
    [{ type: 'QUARANTINE_FILE', params: { path: 'relative' } }, /absolute path/],
    [{ type: 'ISOLATE_ENDPOINT', approvalRef: '' }, /requires a decision-gate approval/],
    [{ type: 'ISOLATE_ENDPOINT', lifetimeSeconds: 901 }, /lifetime/],
  ])('refuses %j', async (patch, re) => {
    const { service } = build();
    await expect(service.issue(fakeManager({ agent: activeAgent }), {
      tenantId: TENANT, deviceId: DEVICE, type: 'ISOLATE_ENDPOINT', params: {}, approvalRef: GATE, actor: 'u', ...(patch as object),
    })).rejects.toThrow(re as RegExp);
  });

  it('refuses an approval reference that is not a passed gate evaluation', async () => {
    const { service } = build();
    await expect(service.issue(fakeManager({ agent: activeAgent, passedGate: false }), {
      tenantId: TENANT, deviceId: DEVICE, type: 'ISOLATE_ENDPOINT', approvalRef: GATE, actor: 'u',
    })).rejects.toThrow(CommandRefusedError);
  });

  it('refuses a device without an active agent', async () => {
    const { service } = build();
    await expect(service.issue(fakeManager({ agent: { ...activeAgent, status: 'revoked' } }), {
      tenantId: TENANT, deviceId: DEVICE, type: 'REFRESH_POLICY', actor: 'u',
    })).rejects.toThrow(/no active enrolled agent/);
  });

  it('fails closed when no command key is available', async () => {
    const { service, keys } = build();
    keys.signerFor.mockRejectedValueOnce(new CommandKeyUnavailableError('none'));
    const m = fakeManager({ agent: activeAgent });
    await expect(service.issue(m, { tenantId: TENANT, deviceId: DEVICE, type: 'REFRESH_POLICY', actor: 'u' }))
      .rejects.toThrow(CommandKeyUnavailableError);
    expect(m.inserted).toHaveLength(0);
  });

  it('refuses approval-gated types on the operator path', async () => {
    const { service } = build();
    await expect(service.issueOperatorCommand(fakeManager({ agent: activeAgent }), {
      tenantId: TENANT, deviceId: DEVICE, type: 'ISOLATE_ENDPOINT', actor: 'u',
    })).rejects.toThrow(/decision-gate approval/);
  });
});

describe('AgentCommandService.dispatchResponseAction', () => {
  const action = {
    id: '33333333-3333-4333-8333-333333333333', tenantId: TENANT, actionKey: 'RESP-1',
    actionType: 'ISOLATE_ENDPOINT', targetType: 'endpoint', targetId: DEVICE, parameters: {}, status: 'approved',
  } as any;
  const healthy = {
    receivedAt: new Date(), moduleHealth: [{ module: 'respond', state: 'healthy' }],
    supportedCommands: ['ISOLATE_ENDPOINT'],
  };
  const gates = [
    { id: 'a0000000-0000-4000-8000-000000000001', gate: 'identity_confidence', passed: true },
    { id: GATE, gate: 'owner_review', passed: true },
  ];

  function bound(service: AgentCommandService, ctx: any, m: any) {
    ctx.isBound = true; ctx.tenantId = TENANT; ctx.manager = m;
    return service;
  }

  it('issues a signed command bound to the final gate evaluation when respond is healthy', async () => {
    const { service, ctx } = build();
    const m = fakeManager({ agent: activeAgent, heartbeat: healthy, gates });
    const result = await bound(service, ctx, m).dispatchResponseAction(action);
    expect(result).toMatchObject({ dispatched: true, target: 'securityiq-agent' });
    expect(m.inserted[0]).toMatchObject({ type: 'ISOLATE_ENDPOINT', approvalRef: GATE, responseActionId: action.id, deviceId: DEVICE });
    expect(result!.reference).toBe(m.inserted[0].id);
    expect(result!.detail).toMatch(/Queued is not completed/);
  });

  it.each([
    ['no agent', { agent: undefined, heartbeat: healthy }],
    ['respond degraded', { agent: activeAgent, heartbeat: { ...healthy, moduleHealth: [{ module: 'respond', state: 'degraded' }] } }],
    ['stale heartbeat', { agent: activeAgent, heartbeat: { ...healthy, receivedAt: new Date(Date.now() - 3600_000) } }],
    ['no heartbeat', { agent: activeAgent, heartbeat: undefined }],
    ['type not supported', { agent: activeAgent, heartbeat: { ...healthy, supportedCommands: ['BLOCK_HASH'] } }],
  ])('returns null (fall back) when %s', async (_name, opts) => {
    const { service, ctx } = build();
    const m = fakeManager({ ...(opts as any), gates });
    expect(await bound(service, ctx, m).dispatchResponseAction(action)).toBeNull();
    expect(m.inserted).toHaveLength(0);
  });

  it('returns null for action types the agent does not perform', async () => {
    const { service, ctx } = build();
    const m = fakeManager({ agent: activeAgent, heartbeat: healthy, gates });
    expect(await bound(service, ctx, m).dispatchResponseAction({ ...action, actionType: 'BLOCK_IP' })).toBeNull();
    expect(await bound(service, ctx, m).dispatchResponseAction({ ...action, actionType: 'ENABLE_FIREWALL' })).toBeNull();
  });

  it('reports (does not fall back) when the agent could act but a gate in the latest batch failed', async () => {
    const { service, ctx } = build();
    const m = fakeManager({ agent: activeAgent, heartbeat: healthy, gates: [{ ...gates[1], passed: false }] });
    const r = await bound(service, ctx, m).dispatchResponseAction(action);
    expect(r).toMatchObject({ dispatched: false, target: 'securityiq-agent' });
    expect(m.inserted).toHaveLength(0);
  });

  describe('explicit approval reference (decision 7)', () => {
    const OTHER = 'a0000000-0000-4000-8000-000000000001';

    it('uses the reference and the manager the caller passes, without inferring', async () => {
      const { service, ctx } = build();
      const m = fakeManager({ agent: activeAgent, heartbeat: healthy, gates });
      // ctx is NOT bound: the explicit manager must be used, not a new transaction.
      const r = await service.dispatchResponseAction(action, { approvalRef: OTHER, manager: m });
      expect(r).toMatchObject({ dispatched: true });
      expect(m.inserted[0].approvalRef).toBe(OTHER);
      expect(m.queries.some((q: string) => q.includes('max(evaluated_at)'))).toBe(false);
      expect(ctx.isBound).toBe(false);
    });

    it('refuses a reference that is not a passed evaluation of this action, and never falls back to inference', async () => {
      const { service } = build();
      for (const ref of ['not-a-uuid', '99999999-9999-4999-8999-999999999999']) {
        const m = fakeManager({ agent: activeAgent, heartbeat: healthy, gates });
        const r = await service.dispatchResponseAction(action, { approvalRef: ref, manager: m });
        expect(r).toMatchObject({ dispatched: false, target: 'securityiq-agent' });
        expect(r!.detail).toMatch(/not a passed decision-gate evaluation of this action/);
        expect(m.inserted).toHaveLength(0);
      }
      const failed = fakeManager({ agent: activeAgent, heartbeat: healthy, gates: [{ ...gates[1], passed: false }] });
      expect(await service.dispatchResponseAction(action, { approvalRef: GATE, manager: failed }))
        .toMatchObject({ dispatched: false });
      const otherAction = fakeManager({ agent: activeAgent, heartbeat: healthy,
        gates: [{ ...gates[1], responseActionId: 'some-other-action' }] });
      expect(await service.dispatchResponseAction(action, { approvalRef: GATE, manager: otherAction }))
        .toMatchObject({ dispatched: false });
    });

    it('still infers the reference for callers that pass none', async () => {
      const { service, ctx } = build();
      const m = fakeManager({ agent: activeAgent, heartbeat: healthy, gates });
      await bound(service, ctx, m).dispatchResponseAction(action, undefined);
      expect(m.inserted[0].approvalRef).toBe(GATE);
    });
  });

  it('reports invalid parameters as NOT enforced rather than re-routing', async () => {
    const { service, ctx } = build();
    const m = fakeManager({ agent: activeAgent, heartbeat: { ...healthy, supportedCommands: ['QUARANTINE_FILE'] }, gates });
    const r = await bound(service, ctx, m).dispatchResponseAction({ ...action, actionType: 'QUARANTINE_FILE', parameters: { path: 'rel' } });
    expect(r).toMatchObject({ dispatched: false });
    expect(r!.detail).toMatch(/has NOT been enforced/);
  });
});

describe('AgentCommandService results and expiry', () => {
  const device = { tenantId: TENANT, deviceId: DEVICE, platform: 'windows' };
  const id = '44444444-4444-4444-8444-444444444444';

  it('applies a result once, audits it, and settles the linked response action', async () => {
    const { service, audit } = build();
    const action = { id: 'act', tenantId: TENANT, status: 'executing', targetType: 'endpoint', targetId: DEVICE, outcome: {} };
    const m = fakeManager({ action });
    m.command = { id, tenantId: TENANT, deviceId: DEVICE, type: 'ISOLATE_ENDPOINT', status: 'delivered', responseActionId: 'act' };
    const r = await service.recordResult(m, device, { command_id: id, status: 'COMMAND_STATUS_SUCCEEDED', detail: 'isolated', module: 'respond' });
    expect(r).toBe('applied');
    expect(m.updated[0].v).toMatchObject({ status: 'succeeded' });
    expect(action.status).toBe('completed');
    expect(audit.append).toHaveBeenCalledWith(m, expect.objectContaining({ action: 'agent.command_result' }));
    expect(m.saved.some((s: any) => s.v.evidenceType === 'remediation_result')).toBe(true);

    m.command.status = 'succeeded';
    expect(await service.recordResult(m, device, { command_id: id, status: 'COMMAND_STATUS_FAILED' })).toBe('ignored');
  });

  it('ignores results for another device\'s command', async () => {
    const { service } = build();
    const m = fakeManager();
    m.command = { id, tenantId: TENANT, deviceId: 'DEV-FFFFFFFFFFFFFFFF', status: 'delivered' };
    expect(await service.recordResult(m, device, { command_id: id, status: 'succeeded' })).toBe('ignored');
    expect(m.updated).toHaveLength(0);
  });

  it('expires due commands, audits them and fails the waiting response action', async () => {
    const { service, audit } = build();
    const action = { id: 'act', tenantId: TENANT, status: 'executing', targetType: 'endpoint', targetId: DEVICE, outcome: {} };
    const m = fakeManager({ action });
    m.expired = [{ id, type: 'ISOLATE_ENDPOINT', device_id: DEVICE, response_action_id: 'act' }];
    expect(await service.expireDue(m, TENANT, DEVICE)).toBe(1);
    expect(m.queries.find((q: string) => q.includes("SET status = 'expired'"))).toMatch(/expires_at <= now\(\)/);
    expect(audit.append).toHaveBeenCalledWith(m, expect.objectContaining({ action: 'agent.command_expired' }));
    expect(action.status).toBe('failed');
  });
});

import { noRotation } from './keys/testing';
import { generateKeyPairSync, randomUUID } from 'crypto';
import { ResponseService } from '../response/response.service';
import { DispatcherService } from '../response/dispatcher.service';
import { evaluateDecisionGates } from '../response/decision-gates';
import { ACTION_CATALOGUE } from '../response/action-catalogue';
import { AgentCommandService } from './agent-command.service';
import { AgentWakeupService } from './agent-wakeup.service';
import { loadAgentControlConfig } from './agent-control.config';
import { CommandKeyUnavailableError } from './keys/command-key.service';
import { rawPublicKey, signEd25519 } from './wire/ed25519';

/**
 * The `agent_operation` path: INSTALL_SOFTWARE, UNINSTALL_SOFTWARE,
 * INSTALL_PATCHES and COLLECT_ARTEFACT approved through the decision gates
 * and dispatched to the SecurityIQ agent
 * (docs/agent/proposals/control-plane-gated-operations.md).
 *
 * The end-to-end case runs the REAL ResponseService, decision gates,
 * DispatcherService and AgentCommandService over an in-memory store that
 * answers the gate SQL with the same semantics as Postgres. The same SQL is
 * checked against Postgres under RLS by __selfcheck__/postgres.ts, and over
 * HTTP with Nest by agent-control.e2e.spec.ts (CI).
 */

const TENANT = '11111111-1111-4111-8111-111111111111';
const DEVICE = 'DEV-0123456789ABCDEF';
const GATE = '22222222-2222-4222-8222-222222222222';
const ACTION_ID = '33333333-3333-4333-8333-333333333333';

/** A small in-memory database: rows by entity name, plus the gate queries. */
function memoryDb(seed: { agent?: any; heartbeat?: any; endpoint?: any } = {}) {
  const rows: Record<string, any[]> = {
    ResponseAction: [], DecisionGateEvaluation: [], AgentCommand: [], Evidence: [],
    DeviceAgent: seed.agent ? [seed.agent] : [],
    AgentHeartbeat: seed.heartbeat ? [seed.heartbeat] : [],
    Endpoint: seed.endpoint ? [seed.endpoint] : [],
  };
  const matches = (row: any, where: any) => Object.entries(where ?? {}).every(([k, v]) => row[k] === v);
  let tx = 0;
  const m: any = {
    rows,
    // One gate batch per transaction shares evaluated_at, as in Postgres (now()).
    transaction: async (fn: any) => { m.batchAt = new Date(Date.now() + tx++); return fn(m); },
    batchAt: new Date(),
    // Column defaults the database would apply.
    create: (e: any, v: any) => (e?.name === 'ResponseAction' ? { approvedBy: [], outcome: null, ...v } : { ...v }),
    findOne: async (e: any, opts: any) => (rows[e?.name] ?? []).find((r) => matches(r, opts?.where)) ?? null,
    find: async (e: any, opts: any) => (rows[e?.name] ?? []).filter((r) => matches(r, opts?.where)),
    save: async (e: any, v: any) => {
      const table = (rows[e?.name] ??= []);
      if (e?.name === 'DecisionGateEvaluation') { v.id = v.id ?? randomUUID(); v.evaluatedAt = m.batchAt; }
      if (e?.name === 'ResponseAction') v.id = v.id ?? ACTION_ID;
      if (!table.includes(v)) table.push(v);
      return v;
    },
    insert: async (e: any, v: any) => { (rows[e?.name] ??= []).push(v); },
    update: async (e: any, where: any, v: any) => {
      const hit = (rows[e?.name] ?? []).filter((r) => matches(r, where));
      for (const r of hit) Object.assign(r, v);
      return { affected: hit.length };
    },
    query: async (sql: string, p: any[] = []) => {
      const evals = rows.DecisionGateEvaluation;
      if (sql.includes('JOIN response_action a')) {
        // gatedApproval: a passed evaluation of an action of this type for this device, no failed gate in its batch.
        const e = evals.find((x) => x.id === p[0] && x.tenantId === p[1] && x.passed);
        const a = e && rows.ResponseAction.find((x) => x.id === e.responseActionId && x.tenantId === e.tenantId);
        const ok = a && a.actionType === p[2] && a.targetType === 'endpoint' && a.targetId === p[3]
          && !evals.some((f) => f.responseActionId === e.responseActionId && f.evaluatedAt === e.evaluatedAt && !f.passed);
        // ...made within the last $5 minutes.
        const recent = e && e.evaluatedAt.getTime() > Date.now() - Number(p[4]) * 60_000;
        return ok && recent ? [{ response_action_id: e.responseActionId, parameters: a.parameters ?? {}, evaluated_at: e.evaluatedAt }] : [];
      }
      if (sql.includes('INSERT INTO agent_approval_use')) {
        // UNIQUE (response_action_id): one command per approved action.
        const uses = (rows.AgentApprovalUse ??= []);
        if (uses.some((u: any) => u.responseActionId === p[1])) return [];
        uses.push({ tenantId: p[0], responseActionId: p[1], evaluationId: p[2], commandId: p[3] });
        return [{ id: randomUUID() }];
      }
      if (sql.includes('response_action_id = $3 AND passed')) {
        const e = evals.find((x) => x.id === p[0] && x.tenantId === p[1] && x.responseActionId === p[2] && x.passed);
        return e ? [{ id: e.id }] : [];
      }
      if (sql.includes('UPDATE agent_command')) return [[], 0];
      return [];
    },
  };
  return m;
}

function services(db: any, opts: { signer?: any } = {}) {
  const config = loadAgentControlConfig({ NODE_ENV: 'test' });
  const key = generateKeyPairSync('ed25519').privateKey;
  const keys = noRotation({
    signerFor: jest.fn(async () => opts.signer ?? ({
      algorithm: 'Ed25519', publicKeyBytes: () => rawPublicKey(key), sign: async (b: Buffer) => signEd25519(key, b),
    })),
  });
  const audit = { append: jest.fn(async () => ({})) };
  const ctx: any = { isBound: true, tenantId: TENANT, manager: db };
  const commands = new AgentCommandService({} as any, config, keys as any, audit as any, new AgentWakeupService(), ctx);
  const dispatcher = new (DispatcherService as any)({ get: () => undefined }, { get: () => undefined }, undefined, undefined, commands) as DispatcherService;
  const outbox = { emit: jest.fn(async () => ({})) };
  const response = new ResponseService(ctx, audit as any, outbox as any, dispatcher);
  return { commands, dispatcher, response, audit, keys };
}

const activeAgent = { tenantId: TENANT, deviceId: DEVICE, status: 'active', platform: 'windows' };
const heartbeat = (module: string, type: string, state = 'healthy') => ({
  tenantId: TENANT, deviceId: DEVICE, receivedAt: new Date(),
  moduleHealth: [{ module, state }, { module: 'respond', state: 'healthy' }], supportedCommands: [type],
});
const endpoint = { tenantId: TENANT, deviceId: DEVICE, identityConfidence: 92, businessCriticality: 'medium' };
const analyst = { userId: 'analyst', tenantId: TENANT, roles: [], capabilities: new Set(['response:execute']) };
const ciso = { userId: 'ciso', tenantId: TENANT, roles: [], capabilities: new Set(['response:execute']) };

describe('agent_operation end to end: gates → dispatch → command → accepted → final', () => {
  it('INSTALL_PATCHES: approved, dispatched with the final gate id, accepted, then succeeded settles the action completed', async () => {
    const db = memoryDb({ agent: activeAgent, heartbeat: heartbeat('patch', 'INSTALL_PATCHES'), endpoint });
    const { response, commands, audit } = services(db);

    const proposed = await response.propose(analyst as any, {
      actionType: 'INSTALL_PATCHES', targetId: DEVICE, automationLevel: 'one_click_approve',
      parameters: { patchIds: 'kb5034441,kb5034122' },
    });
    expect(proposed).toMatchObject({ mode: 'agent_operation', reversible: false, blastRadius: 'device', status: 'proposed' });
    await response.approve(ciso as any, proposed.actionKey);

    const { action, decision, dispatch } = await response.execute(analyst as any, proposed.actionKey);
    expect(decision.allowed).toBe(true);
    const finalGate = db.rows.DecisionGateEvaluation[db.rows.DecisionGateEvaluation.length - 1];
    expect(finalGate.gate).toBe('owner_review');
    expect(dispatch).toMatchObject({ dispatched: true, target: 'securityiq-agent' });
    expect(action.status).toBe('executing');

    // The command: signed, bound to this device, the final gate evaluation and this action.
    expect(db.rows.AgentCommand).toHaveLength(1);
    const cmd = db.rows.AgentCommand[0];
    expect(cmd).toMatchObject({
      type: 'INSTALL_PATCHES', deviceId: DEVICE, approvalRef: finalGate.id, responseActionId: action.id,
      params: { patchIds: 'kb5034441,kb5034122' }, status: 'queued', issuedBy: 'dispatcher',
    });
    expect(dispatch.reference).toBe(cmd.id);
    expect(typeof cmd.signature).toBe('string');
    cmd.status = 'delivered';

    // Decision 3: accepted keeps the action executing, with a 24 h deadline.
    const dev = { tenantId: TENANT, deviceId: DEVICE, platform: 'windows' };
    expect(await commands.recordResult(db, dev, { command_id: cmd.id, status: 'COMMAND_STATUS_ACCEPTED', detail: 'installing', module: 'patch' })).toBe('applied');
    expect(cmd.status).toBe('accepted');
    expect(cmd.finalDeadlineAt.getTime() - new Date(cmd.issuedAt).getTime()).toBe(24 * 3600_000);
    expect(action.status).toBe('executing');

    // The final result settles the response action.
    expect(await commands.recordResult(db, dev, { command_id: cmd.id, status: 'COMMAND_STATUS_SUCCEEDED', detail: '2 patches installed', module: 'patch' })).toBe('applied');
    expect(cmd.status).toBe('succeeded');
    expect(action.status).toBe('completed');
    expect(action.outcome).toMatchObject({ agentCommandId: cmd.id, agentStatus: 'succeeded' });
    expect(db.rows.Evidence.some((e: any) => e.body?.commandId === cmd.id && e.body?.succeeded === true)).toBe(true);
    expect(audit.append).toHaveBeenCalledWith(db, expect.objectContaining({ action: 'response.completed' }));
  });

  it('a final failure settles the action failed', async () => {
    const db = memoryDb({ agent: activeAgent, heartbeat: heartbeat('software', 'UNINSTALL_SOFTWARE'), endpoint });
    const { response, commands } = services(db);
    const p = await response.propose(analyst as any, { actionType: 'UNINSTALL_SOFTWARE', targetId: DEVICE, parameters: { softwareId: 'vlc' } });
    await response.approve(ciso as any, p.actionKey);
    const { action } = await response.execute(analyst as any, p.actionKey);
    const cmd = db.rows.AgentCommand[0];
    cmd.status = 'delivered';
    const dev = { tenantId: TENANT, deviceId: DEVICE, platform: 'windows' };
    await commands.recordResult(db, dev, { command_id: cmd.id, status: 'COMMAND_STATUS_ACCEPTED', detail: 'msiexec /x', module: 'software' });
    await commands.recordResult(db, dev, { command_id: cmd.id, status: 'COMMAND_STATUS_FAILED', detail: 'exit 1603', module: 'software' });
    expect(action.status).toBe('failed');
    expect(action.failureReason).toMatch(/exit 1603/);
  });

  it('COLLECT_ARTEFACT: needs a healthy collect module; accepted stays open 2 h, then the result settles the action', async () => {
    // Not enforced while collect is absent (only respond healthy) or degraded.
    for (const hb of [
      { ...heartbeat('respond', 'COLLECT_ARTEFACT'), moduleHealth: [{ module: 'respond', state: 'healthy' }] },
      heartbeat('collect', 'COLLECT_ARTEFACT', 'degraded'),
    ]) {
      const db = memoryDb({ agent: activeAgent, heartbeat: hb, endpoint });
      const { response } = services(db);
      const p = await response.propose(analyst as any, { actionType: 'COLLECT_ARTEFACT', targetId: DEVICE, parameters: { artefactId: 'windows.prefetch' } });
      await response.approve(ciso as any, p.actionKey);
      const { dispatch } = await response.execute(analyst as any, p.actionKey);
      expect(dispatch).toMatchObject({ dispatched: false, reference: null });
      expect(dispatch.detail).toMatch(/'collect' module/);
      expect(dispatch.detail).toMatch(/has NOT been enforced/);
      expect(db.rows.AgentCommand).toHaveLength(0);
    }

    const db = memoryDb({ agent: activeAgent, heartbeat: heartbeat('collect', 'COLLECT_ARTEFACT'), endpoint });
    const { response, commands } = services(db);
    const p = await response.propose(analyst as any, { actionType: 'COLLECT_ARTEFACT', targetId: DEVICE, parameters: { artefactId: 'windows.prefetch' } });
    await response.approve(ciso as any, p.actionKey);
    const { action, dispatch } = await response.execute(analyst as any, p.actionKey);
    expect(dispatch).toMatchObject({ dispatched: true, target: 'securityiq-agent' });
    const cmd = db.rows.AgentCommand[0];
    expect(cmd).toMatchObject({ type: 'COLLECT_ARTEFACT', params: { artefactId: 'windows.prefetch' }, responseActionId: action.id });
    cmd.status = 'delivered';
    const dev = { tenantId: TENANT, deviceId: DEVICE, platform: 'windows' };
    expect(await commands.recordResult(db, dev, { command_id: cmd.id, status: 'COMMAND_STATUS_ACCEPTED', detail: 'collecting', module: 'collect' })).toBe('applied');
    expect(cmd.status).toBe('accepted');
    expect(cmd.finalDeadlineAt.getTime() - new Date(cmd.issuedAt).getTime()).toBe(2 * 3600_000);
    expect(action.status).toBe('executing');
    expect(await commands.recordResult(db, dev, { command_id: cmd.id, status: 'COMMAND_STATUS_SUCCEEDED', detail: 'uploaded', module: 'collect' })).toBe('applied');
    expect(action.status).toBe('completed');
  });

  it('with the owning module unhealthy: approved and recorded, NOT enforced, no command', async () => {
    const db = memoryDb({ agent: activeAgent, heartbeat: heartbeat('patch', 'INSTALL_PATCHES', 'degraded'), endpoint });
    const { response } = services(db);
    const p = await response.propose(analyst as any, { actionType: 'INSTALL_PATCHES', targetId: DEVICE, parameters: { patchIds: 'kb1' } });
    await response.approve(ciso as any, p.actionKey);
    const { action, dispatch } = await response.execute(analyst as any, p.actionKey);
    expect(dispatch.dispatched).toBe(false);
    expect(dispatch.detail).toMatch(/'patch' module is degraded.*has NOT been enforced/);
    expect(action.status).toBe('approved');
    expect(db.rows.AgentCommand).toHaveLength(0);
  });

  it('cannot be proposed at an automatic level, and without a human approval the gates refuse it', async () => {
    const db = memoryDb({ agent: activeAgent, heartbeat: heartbeat('software', 'INSTALL_SOFTWARE'), endpoint });
    const { response } = services(db);
    for (const level of ['pre_authorized', 'automatic_low_impact']) {
      await expect(response.propose(analyst as any, { actionType: 'INSTALL_SOFTWARE', targetId: DEVICE, automationLevel: level,
        parameters: { softwareId: 'vlc' } })).rejects.toMatchObject({ status: 400 });
    }
    const p = await response.propose(analyst as any, { actionType: 'INSTALL_SOFTWARE', targetId: DEVICE, parameters: { softwareId: 'vlc' } });
    await expect(response.execute(analyst as any, p.actionKey)).rejects.toMatchObject({ status: 400 });
    expect(db.rows.DecisionGateEvaluation.find((g: any) => g.gate === 'reversibility').passed).toBe(false);
    expect(db.rows.AgentCommand).toHaveLength(0);
  });
});

describe('decision gates on agent operations (unchanged gates, catalogue properties)', () => {
  const base = (t: keyof typeof ACTION_CATALOGUE, over: object = {}) => ({
    identityConfidence: 90, evidenceCount: 2, businessCriticality: 'medium' as const,
    requesterCapabilities: new Set(['response:execute']), requestedBy: 'analyst',
    blastRadius: ACTION_CATALOGUE[t].blastRadius, reversible: ACTION_CATALOGUE[t].reversible, mutating: true,
    automationLevel: 'one_click_approve' as const, approvals: ['ciso'], ...over,
  });
  it.each(['INSTALL_SOFTWARE', 'UNINSTALL_SOFTWARE', 'INSTALL_PATCHES', 'COLLECT_ARTEFACT'] as const)('%s needs an explicit human approval and never runs automatically', (t) => {
    expect(evaluateDecisionGates(base(t)).allowed).toBe(true);
    expect(evaluateDecisionGates(base(t, { approvals: [] })).blockedBy).toContain('reversibility');
    expect(evaluateDecisionGates(base(t, { automationLevel: 'pre_authorized' })).blockedBy).toContain('reversibility');
    expect(evaluateDecisionGates(base(t, { automationLevel: 'automatic_low_impact' })).blockedBy).toContain('reversibility');
  });
});

describe('AgentCommandService.dispatchGatedOperation', () => {
  const action = (over: object = {}) => ({
    id: ACTION_ID, tenantId: TENANT, actionKey: 'RESP-1', actionType: 'INSTALL_PATCHES', targetType: 'endpoint', targetId: DEVICE,
    mode: 'agent_operation', automationLevel: 'one_click_approve', approvedBy: ['ciso'], status: 'approved',
    parameters: { patchIds: 'kb1' }, ...over,
  }) as any;
  /** A db holding a passed evaluation batch (final gate = GATE) for the action. */
  function seeded(seed: object, act = action()) {
    const db = memoryDb(seed as any);
    db.rows.ResponseAction.push(act);
    const at = new Date();
    db.rows.DecisionGateEvaluation.push(
      { id: randomUUID(), tenantId: TENANT, responseActionId: act.id, gate: 'identity_confidence', passed: true, evaluatedAt: at },
      { id: GATE, tenantId: TENANT, responseActionId: act.id, gate: 'owner_review', passed: true, evaluatedAt: at },
    );
    return db;
  }

  it.each([
    ['INSTALL_PATCHES', 'patch', { patchIds: 'kb1,kb2' }],
    ['UNINSTALL_SOFTWARE', 'software', { softwareId: 'vlc' }],
    ['COLLECT_ARTEFACT', 'collect', { artefactId: 'windows.prefetch' }],
  ])('issues %s when the %s module is healthy, with the approval ref and the action link', async (type, module, params) => {
    const act = action({ actionType: type, parameters: params });
    const db = seeded({ agent: activeAgent, heartbeat: heartbeat(module as string, type as string) }, act);
    const { commands } = services(db);
    const r = await commands.dispatchGatedOperation(act, { approvalRef: GATE, manager: db });
    expect(r).toMatchObject({ dispatched: true, target: 'securityiq-agent' });
    expect(db.rows.AgentCommand[0]).toMatchObject({ type, params, approvalRef: GATE, responseActionId: ACTION_ID });
    expect(r.detail).toMatch(/Queued is not completed/);
  });

  it('INSTALL_SOFTWARE with no package for the platform is approved but NOT enforced', async () => {
    const act = action({ actionType: 'INSTALL_SOFTWARE', parameters: { softwareId: 'vlc' } });
    const db = seeded({ agent: activeAgent, heartbeat: heartbeat('software', 'INSTALL_SOFTWARE') }, act);
    const r = await services(db).commands.dispatchGatedOperation(act, { approvalRef: GATE, manager: db });
    expect(r).toMatchObject({ dispatched: false, reference: null });
    expect(r.detail).toMatch(/No approved software package 'vlc'.*has NOT been enforced/);
    expect(db.rows.AgentCommand).toHaveLength(0);
  });

  it.each([
    ['no enrolled agent', {}, /no enrolled SecurityIQ agent/],
    ['no heartbeat', { agent: activeAgent }, /not reported a heartbeat/],
    ['a revoked agent', { agent: { ...activeAgent, status: 'revoked' }, heartbeat: heartbeat('patch', 'INSTALL_PATCHES') }, /no active SecurityIQ agent/],
    ['only respond healthy (wrong module)', { agent: activeAgent, heartbeat: heartbeat('software', 'INSTALL_PATCHES') }, /does not run the 'patch' module/],
    ['patch failed', { agent: activeAgent, heartbeat: heartbeat('patch', 'INSTALL_PATCHES', 'failed') }, /'patch' module is failed/],
    ['the type not declared', { agent: activeAgent, heartbeat: heartbeat('patch', 'SCAN_PATH') }, /not declared support for INSTALL_PATCHES/],
    ['a stale heartbeat', { agent: activeAgent, heartbeat: { ...heartbeat('patch', 'INSTALL_PATCHES'), receivedAt: new Date(Date.now() - 3600_000) } }, /heartbeat is \d+s old/],
  ])('with %s: approved but NOT enforced, nothing issued', async (_n, seed, re) => {
    const db = seeded(seed);
    const r = await services(db).commands.dispatchGatedOperation(action(), { approvalRef: GATE, manager: db });
    expect(r).toMatchObject({ dispatched: false, target: 'securityiq-agent', reference: null });
    expect(r.detail).toMatch(re as RegExp);
    expect(r.detail).toMatch(/has NOT been enforced/);
    expect(db.rows.AgentCommand).toHaveLength(0);
  });

  it.each([
    ['an automatic level', { automationLevel: 'automatic_low_impact' }, /may not run at 'automatic_low_impact'/],
    ['a pre-authorised level', { automationLevel: 'pre_authorized' }, /may not run at 'pre_authorized'/],
    ['no human approval', { approvedBy: [] }, /needs an explicit human approval/],
    ['a non-endpoint target', { targetType: 'user' }, /targets one endpoint/],
    ['an undeclared parameter', { parameters: { patchIds: 'kb1', script: 'x' } }, /Unexpected parameter\(s\) script/],
    ['a non-agent-operation type', { actionType: 'ISOLATE_ENDPOINT', parameters: {} }, /not an agent operation/],
    ['a generic execution type', { actionType: 'RUN_COMMAND', parameters: {} }, /not an agent operation/],
    ['a malformed catalogue id', { parameters: { patchIds: 'kb1; reboot' } }, /catalogue id/],
  ])('refuses %s', async (_n, over, re) => {
    const act = action(over);
    const db = seeded({ agent: activeAgent, heartbeat: heartbeat('patch', 'INSTALL_PATCHES') }, act);
    const r = await services(db).commands.dispatchGatedOperation(act, { approvalRef: GATE, manager: db });
    expect(r.dispatched).toBe(false);
    expect(r.detail).toMatch(re as RegExp);
    expect(db.rows.AgentCommand).toHaveLength(0);
  });

  it('refuses an approval reference that is not a passed evaluation of THIS action', async () => {
    const db = seeded({ agent: activeAgent, heartbeat: heartbeat('patch', 'INSTALL_PATCHES') });
    const other = action({ id: '99999999-9999-4999-8999-999999999999' });
    db.rows.ResponseAction.push(other);
    const r = await services(db).commands.dispatchGatedOperation(other, { approvalRef: GATE, manager: db });
    expect(r).toMatchObject({ dispatched: false });
    expect(r.detail).toMatch(/not a passed decision-gate evaluation of this action/);
    expect(db.rows.AgentCommand).toHaveLength(0);
  });

  it('refuses an approval whose batch had a failed gate (issue re-checks it)', async () => {
    const db = seeded({ agent: activeAgent, heartbeat: heartbeat('patch', 'INSTALL_PATCHES') });
    const at = db.rows.DecisionGateEvaluation[1].evaluatedAt;
    db.rows.DecisionGateEvaluation.push({ id: randomUUID(), tenantId: TENANT, responseActionId: ACTION_ID, gate: 'reversibility', passed: false, evaluatedAt: at });
    const r = await services(db).commands.dispatchGatedOperation(action(), { approvalRef: GATE, manager: db });
    expect(r.dispatched).toBe(false);
    expect(r.detail).toMatch(/is not a passed decision-gate evaluation approving INSTALL_PATCHES/);
  });

  it('reports a missing command key as NOT enforced', async () => {
    const db = seeded({ agent: activeAgent, heartbeat: heartbeat('patch', 'INSTALL_PATCHES') });
    const { commands, keys } = services(db);
    keys.signerFor.mockRejectedValueOnce(new CommandKeyUnavailableError('no key for tenant'));
    const r = await commands.dispatchGatedOperation(action(), { approvalRef: GATE, manager: db });
    expect(r).toMatchObject({ dispatched: false });
    expect(r.detail).toMatch(/no key for tenant.*has NOT been enforced/);
  });

  it('issue refuses linking a command to an action other than the one the approval approves', async () => {
    const db = seeded({ agent: activeAgent, heartbeat: heartbeat('patch', 'INSTALL_PATCHES') });
    await expect(services(db).commands.issue(db, {
      tenantId: TENANT, deviceId: DEVICE, type: 'INSTALL_PATCHES', params: { patchIds: 'kb1' }, approvalRef: GATE,
      responseActionId: '99999999-9999-4999-8999-999999999999', actor: 'dispatcher',
    })).rejects.toThrow(/approves another response action/);
  });

  // ── SR-02 (security review 2026-12-10): approvals bound, single use, recent ──

  describe('SR-02: an approval authorises exactly one command with exactly the approved parameters', () => {
    const softwareAct = () => action({ actionType: 'UNINSTALL_SOFTWARE', parameters: { softwareId: 'vlc' } });
    const seededSoftware = () => seeded({ agent: activeAgent, heartbeat: heartbeat('software', 'UNINSTALL_SOFTWARE') }, softwareAct());
    const operator = (db: any, params: Record<string, string>, approvalRef = GATE) => services(db).commands.issueGatedOperation(db, {
      tenantId: TENANT, deviceId: DEVICE, type: 'UNINSTALL_SOFTWARE', params, approvalRef, actor: 'operator' });

    it('a different parameter is refused: an approval for {softwareId: vlc} never issues {softwareId: other}', async () => {
      const db = seededSoftware();
      await expect(operator(db, { softwareId: 'corporate-edr' })).rejects.toThrow(/approves UNINSTALL_SOFTWARE with other parameters/);
      expect(db.rows.AgentCommand).toHaveLength(0);
      expect(db.rows.AgentApprovalUse ?? []).toHaveLength(0); // a refusal spends nothing
      for (const type of ['INSTALL_PATCHES', 'COLLECT_ARTEFACT'] as const) {
        const params = type === 'INSTALL_PATCHES' ? { patchIds: 'kb1,kb2' } : { artefactId: 'windows.prefetch' };
        const act = action({ actionType: type, parameters: params });
        const d = seeded({ agent: activeAgent }, act);
        const other = type === 'INSTALL_PATCHES' ? { patchIds: 'kb1,kb2,kb999' } : { artefactId: 'browser.history' };
        await expect(services(d).commands.issueGatedOperation(d, { tenantId: TENANT, deviceId: DEVICE, type, params: other,
          approvalRef: GATE, actor: 'operator' })).rejects.toThrow(/other parameters/);
        // Normalised (whitespace in the list) but otherwise exact: the approved command itself is fine.
        const same = type === 'INSTALL_PATCHES' ? { patchIds: 'kb1, kb2' } : params;
        if (type === 'INSTALL_PATCHES') {
          await expect(services(d).commands.issueGatedOperation(d, { tenantId: TENANT, deviceId: DEVICE, type, params: same,
            approvalRef: GATE, actor: 'operator' })).rejects.toThrow(/catalogue id|other parameters/); // the agent's list format has no spaces
        }
      }
    });

    it('reuse is refused: the dispatcher spends the approval, the operator route cannot issue it again', async () => {
      const db = seededSoftware();
      const r = await services(db).commands.dispatchGatedOperation(softwareAct(), { approvalRef: GATE, manager: db });
      expect(r).toMatchObject({ dispatched: true });
      expect(db.rows.AgentApprovalUse).toHaveLength(1);
      await expect(operator(db, { softwareId: 'vlc' })).rejects.toThrow(/already been used/);
      // ...nor the dispatcher a second time for the same action.
      const again = await services(db).commands.dispatchGatedOperation(softwareAct(), { approvalRef: GATE, manager: db });
      expect(again).toMatchObject({ dispatched: false });
      expect(again.detail).toMatch(/already been used.*has NOT been enforced/);
      expect(db.rows.AgentCommand).toHaveLength(1);
    });

    it('an approval older than AGENT_APPROVAL_MAX_AGE_MINUTES (60) is refused', async () => {
      const db = seededSoftware();
      for (const e of db.rows.DecisionGateEvaluation) e.evaluatedAt = new Date(Date.now() - 61 * 60_000);
      await expect(operator(db, { softwareId: 'vlc' })).rejects.toThrow(/within the last 60 minutes/);
      expect(db.rows.AgentCommand).toHaveLength(0);
    });

    it('concurrent reuse: of two simultaneous issues with one approval exactly one command is queued', async () => {
      const db = seededSoftware();
      const results = await Promise.allSettled([operator(db, { softwareId: 'vlc' }), operator(db, { softwareId: 'vlc' })]);
      expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
      expect(results.filter((r) => r.status === 'rejected').map((r: any) => String(r.reason?.message))[0]).toMatch(/already been used/);
      expect(db.rows.AgentCommand).toHaveLength(1);
      // (Real concurrency under the UNIQUE constraint: __selfcheck__/postgres.ts.)
    });
  });
});

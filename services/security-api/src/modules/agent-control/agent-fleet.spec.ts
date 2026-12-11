import { generateKeyPairSync } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { AgentCommandService, toWireCommand } from './agent-command.service';
import { AgentControlAdminController } from './agent-control-admin.controller';
import { AgentEventsService } from './agent-events.service';
import { AgentFleetController } from './agent-fleet.controller';
import { AgentFleetService } from './agent-fleet.service';
import { AgentPolicyService } from './agent-policy.service';
import { AgentWakeupService } from './agent-wakeup.service';
import { loadAgentControlConfig } from './agent-control.config';
import { noRotation } from './keys/testing';
import { commandSigningBytes } from './wire/canonical';
import { rawPublicKey, signEd25519, verifyEd25519 } from './wire/ed25519';
import {
  AUTO_QUARANTINE_COLUMNS, INSERT_AUTO_QUARANTINE_SQL, autoQuarantineView, checkAutoQuarantinePolicy, toAutoQuarantineRow,
} from './wire/auto-quarantine';
import { validateEvent } from './wire/events';

/**
 * Round 12: automatic quarantine on the server (decision 10) and the Agent
 * Fleet console APIs (decision 12).
 */

const TENANT = '11111111-1111-4111-8111-111111111111';
const DEVICE = 'DEV-0123456789ABCDEF';
const ROW_ID = '55555555-5555-4555-8555-555555555555';
const SHA = 'ab'.repeat(32);
const QID = 'q0123456789abcdef01234567';
const GATE_REF = '22222222-2222-4222-8222-222222222222';

/** An automatic quarantine exactly as the respond module emits it (autoq lane, CONTRACTS.md "Automatic response actions"). */
function autoEvent(over: Record<string, any> = {}, raw: Record<string, any> = {}) {
  return {
    event_key: '0000000000000001aaaaaaaaaaaaaaaa', event_type: 'response_action', severity: 'critical',
    occurred_at: '2026-12-11T10:00:00Z', device_id: DEVICE, hostname: 'pc-1', module: 'respond',
    file: { file_path: 'C:\\Users\\a\\Downloads\\evil.exe', file_hash: SHA, file_size: 12345 },
    rule: { rule_id: 'SIQ.Hash.Blocklist' }, response_status: 'quarantined', command_id: `auto-${QID}`, automatic: true,
    raw_event: { action: 'QUARANTINE_FILE', automatic: true, quarantine_id: QID, detection: 'SIQ.Hash.Blocklist',
      detection_severity: 'critical', detected_by: 'prevent', detection_event_key: '0000000000000000bbbbbbbbbbbbbbbb', sha256: SHA, ...raw },
    ...over,
  };
}

describe('automatic quarantine events (decision 10)', () => {
  it('accepts the agent\'s automatic quarantine and its refused attempt', () => {
    expect(validateEvent(autoEvent(), DEVICE)).toEqual([]);
    const failed = autoEvent({ response_status: 'failed', command_id: 'auto-0000000000000001aaaaaaaaaaaaaaaa' }, { quarantine_id: undefined, error: 'refused: protected path' });
    expect(validateEvent(failed, DEVICE)).toEqual([]);
  });

  it('mirrors the Go rules: automatic only on response_action with auto-<id>; auto- reserved; boolean only', () => {
    expect(validateEvent(autoEvent({ event_type: 'detection' }), DEVICE).join()).toMatch(/only response_action events may be automatic/);
    expect(validateEvent(autoEvent({ command_id: 'cmd-1' }), DEVICE).join()).toMatch(/command_id auto-<id>/);
    expect(validateEvent(autoEvent({ command_id: 'auto-' }), DEVICE).join()).toMatch(/command_id auto-<id>/);
    expect(validateEvent(autoEvent({ automatic: undefined }), DEVICE).join()).toMatch(/reserved for automatic actions/);
    expect(validateEvent(autoEvent({ automatic: 'true' }), DEVICE).join()).toMatch(/automatic must be a boolean/);
    // An ordinary response_action is unchanged.
    expect(validateEvent(autoEvent({ automatic: undefined, command_id: '9b0c1d2e-0000-4000-8000-000000000000' }), DEVICE)).toEqual([]);
  });

  it('refuses a "quarantined" automatic event without a restorable quarantine id', () => {
    expect(validateEvent(autoEvent({}, { quarantine_id: undefined }), DEVICE).join()).toMatch(/raw_event.quarantine_id/);
    expect(validateEvent(autoEvent({}, { quarantine_id: 'Q/../x' }), DEVICE).join()).toMatch(/raw_event.quarantine_id/);
  });

  it('maps a quarantine to an agent_auto_quarantine row: file, hash, detection, quarantine id, device', () => {
    expect(toAutoQuarantineRow(autoEvent() as any, TENANT)).toEqual({
      tenant_id: TENANT, device_id: DEVICE, event_key: '0000000000000001aaaaaaaaaaaaaaaa', outcome: 'quarantined', quarantine_id: QID,
      file_path: 'C:\\Users\\a\\Downloads\\evil.exe', file_hash: SHA, file_size: 12345, detection: 'SIQ.Hash.Blocklist',
      detection_severity: 'critical', detected_by: 'prevent', detection_event_key: '0000000000000000bbbbbbbbbbbbbbbb',
      error: null, hostname: 'pc-1', occurred_at: '2026-12-11T10:00:00Z',
    });
    const failed = toAutoQuarantineRow(autoEvent({ response_status: 'failed' }, { quarantine_id: undefined, error: 'refused: protected path' }) as any, TENANT);
    expect(failed).toMatchObject({ outcome: 'failed', quarantine_id: null, error: 'refused: protected path' });
    // Not an automatic quarantine: no row.
    expect(toAutoQuarantineRow(autoEvent({ automatic: undefined }) as any, TENANT)).toBeNull();
    expect(toAutoQuarantineRow(autoEvent({}, { action: 'BLOCK_HASH' }) as any, TENANT)).toBeNull();
  });

  it('AgentEventsService stores it in security_event (marked automatic) AND records it, once per event key', () => {
    const ev = autoEvent();
    const r = AgentEventsService.prepare({ tenantId: TENANT, deviceId: DEVICE } as any,
      { schema_version: '2.1.0', agent_version: '0.9.0' }, [ev, ev, autoEvent({ event_type: 'detection', automatic: undefined, command_id: undefined, event_key: 'k2' })]);
    expect(r.rows).toHaveLength(2);
    expect(r.rows[0]).toMatchObject({ event_type: 'response_action', response_status: 'quarantined', file_hash: SHA, device_id: DEVICE });
    expect((r.rows[0].metadata as any).agent).toMatchObject({ automatic: true, command_id: `auto-${QID}` });
    expect(r.autoQuarantines).toHaveLength(1);
    expect(r.autoQuarantines[0]).toMatchObject({ tenant_id: TENANT, device_id: DEVICE, quarantine_id: QID });
  });

  it('the insert is idempotent and parameterised in column order', () => {
    expect(INSERT_AUTO_QUARANTINE_SQL).toMatch(/ON CONFLICT DO NOTHING/);
    expect(INSERT_AUTO_QUARANTINE_SQL.match(/\$\d+/g)).toHaveLength(AUTO_QUARANTINE_COLUMNS.length);
  });

  it('a device can only report about itself', () => {
    expect(validateEvent(autoEvent({ device_id: 'DEV-FFFFFFFFFFFFFFFF' }), DEVICE).join()).toMatch(/authenticated device/);
  });
});

describe('prevent.auto_quarantine policy keys (decision 10)', () => {
  function policyService() {
    const { privateKey } = generateKeyPairSync('ed25519');
    const keys = noRotation({ signerFor: async () => ({ algorithm: 'Ed25519', publicKeyBytes: () => rawPublicKey(privateKey),
      sign: async (b: Buffer) => signEd25519(privateKey, b) }) });
    return new AgentPolicyService(keys as any, { append: jest.fn(async () => ({})) } as any);
  }

  it('accepts the pilot settings and the defaults', () => {
    expect(checkAutoQuarantinePolicy({ auto_quarantine: { enabled: true, min_severity: 'high', max_per_hour: 20, include_archives: false } })).toEqual([]);
    expect(checkAutoQuarantinePolicy({ auto_quarantine: { max_per_hour: 0, min_severity: null } })).toEqual([]);
    expect(checkAutoQuarantinePolicy({ auto_quarantine: { enabled: false } })).toEqual([]);
    expect(checkAutoQuarantinePolicy({ auto_quarantine: { min_severity: 'critical' } })).toEqual([]);
    expect(checkAutoQuarantinePolicy({})).toEqual([]);
    expect(AgentPolicyService.sectionsFrom({ prevent: { auto_quarantine: { enabled: true, min_severity: 'high', max_per_hour: 1000 } } }))
      .toEqual({ prevent: '{"auto_quarantine":{"enabled":true,"min_severity":"high","max_per_hour":1000}}' });
  });

  it('refuses wrong types, unknown keys, severities the agent cannot act on, and caps out of range', () => {
    const bad: unknown[] = [
      { auto_quarantine: true }, { auto_quarantine: [] },
      { auto_quarantine: { enabled: 'true' } }, { auto_quarantine: { enabled: 1 } },
      { auto_quarantine: { min_severity: 'medium' } }, { auto_quarantine: { min_severity: 'HIGH' } },
      { auto_quarantine: { max_per_hour: -1 } }, { auto_quarantine: { include_archives: 'yes' } }, { auto_quarantine: { max_per_hour: 1001 } }, { auto_quarantine: { max_per_hour: 2.5 } },
      { auto_quarantine: { max_per_hour: '10' } }, { auto_quarantine: { enable: true } },
    ];
    for (const b of bad) expect(checkAutoQuarantinePolicy(b).length).toBeGreaterThan(0);
    expect(() => AgentPolicyService.sectionsFrom({ prevent: { auto_quarantine: { enabled: true, min_severity: 'low' } } }))
      .toThrow(/prevent.auto_quarantine.min_severity/);
    expect(() => AgentPolicyService.sectionsFrom({ prevent: '{"auto_quarantine":{"max_per_hour":5000}}' })).toThrow(/max_per_hour/);
    expect(() => AgentPolicyService.sectionsFrom({ prevent: { auto_quarantine: { enabeld: true } } })).toThrow(/not a known key/);
  });

  it('the pilot policy (devcp example) passes the server checks', () => {
    // Walk up to the repository root (the runner may run a copy of the sources).
    let dir = __dirname; let file = '';
    for (let i = 0; i < 10 && !file; i++) {
      const f = join(dir, 'agent/securityiq-agent/cmd/devcp/examples/pilot-policy.json');
      try { readFileSync(f); file = f; } catch { dir = join(dir, '..'); }
    }
    const pilot = JSON.parse(readFileSync(file, 'utf8'));
    const sections = Object.fromEntries(Object.entries(pilot).filter(([k]) => !k.startsWith('_')));
    expect(checkAutoQuarantinePolicy(pilot.prevent)).toEqual([]);
    expect(Object.keys(AgentPolicyService.sectionsFrom(sections))).toContain('prevent');
  });

  it('publish refuses before anything is signed or stored', async () => {
    const service = policyService();
    const m: any = { query: jest.fn(async () => [{ next: 1 }]), create: (_e: any, v: any) => v, insert: jest.fn() };
    await expect(service.publish(m, TENANT, 'op', { prevent: { auto_quarantine: { enabled: 'yes' } } })).rejects.toMatchObject({ status: 400 });
    expect(m.insert).not.toHaveBeenCalled();
  });
});

// ── Restore of an automatic quarantine ──────────────────────────────────────

function restoreHarness(opts: { item?: any; open?: any; heartbeat?: any; agent?: any } = {}) {
  const config = loadAgentControlConfig({ NODE_ENV: 'test' });
  const { privateKey } = generateKeyPairSync('ed25519');
  const pub = rawPublicKey(privateKey);
  const keys = noRotation({ signerFor: jest.fn(async () => ({ algorithm: 'Ed25519', publicKeyBytes: () => pub,
    sign: async (b: Buffer) => signEd25519(privateKey, b) })) });
  const audit = { append: jest.fn(async () => ({})) };
  const service = new AgentCommandService({} as any, config, keys as any, audit as any, new AgentWakeupService(), { isBound: false } as any);
  const item = opts.item === undefined ? {
    id: ROW_ID, device_id: DEVICE, event_key: 'ek1', outcome: 'quarantined', quarantine_id: QID, file_path: 'C:\\x\\evil.exe',
    file_hash: SHA, file_size: '12', detection: 'SIQ.Hash.Blocklist', detection_severity: 'critical', detected_by: 'prevent',
    occurred_at: new Date(), received_at: new Date(),
  } : opts.item;
  const heartbeat = opts.heartbeat === undefined
    ? { receivedAt: new Date(), moduleHealth: [{ module: 'respond', state: 'healthy' }], supportedCommands: ['RESTORE_FILE', 'QUARANTINE_FILE'] }
    : opts.heartbeat;
  const inserted: any[] = [];
  const queries: Array<{ sql: string; params: any[] }> = [];
  const m: any = {
    inserted, queries,
    create: (_e: any, v: any) => ({ ...v }),
    insert: async (_e: any, v: any) => { inserted.push(v); },
    findOne: async (e: any) => {
      if (e?.name === 'AgentHeartbeat') return heartbeat;
      if (e?.name === 'DeviceAgent') return opts.agent === undefined ? { tenantId: TENANT, deviceId: DEVICE, status: 'active', platform: 'windows' } : opts.agent;
      return null;
    },
    query: async (sql: string, params: any[] = []) => {
      queries.push({ sql, params });
      if (sql.includes('FROM agent_auto_quarantine q')) return item ? [item] : [];
      if (sql.includes("type = 'RESTORE_FILE' AND params ->> 'quarantineId' = $3")) return opts.open ? [opts.open] : [];
      if (sql.includes('decision_gate_evaluation') || sql.includes('agent_approval_use')) throw new Error(`unexpected approval query: ${sql.slice(0, 60)}`);
      return [];
    },
  };
  return { service, m, audit, pub };
}

describe('AgentCommandService.issueAutoQuarantineRestore', () => {
  const input = { tenantId: TENANT, deviceId: DEVICE, quarantineId: QID, reason: 'false positive: signed in-house tool', actor: 'op-2' };

  it('issues a signed RESTORE_FILE with the quarantine id the device reported, audited, no gate lookup', async () => {
    const { service, m, audit, pub } = restoreHarness();
    const r = await service.issueAutoQuarantineRestore(m, input);
    expect(r.command).toMatchObject({ type: 'RESTORE_FILE', deviceId: DEVICE, params: { quarantineId: QID }, approvalRef: ROW_ID, responseActionId: null, status: 'queued' });
    const wire = toWireCommand(r.command);
    const bytes = commandSigningBytes({ id: wire.id, type: wire.type, device_id: wire.device_id, approval_ref: wire.approval_ref,
      issued_at: Date.parse(wire.issued_at) / 1000, expires_at: Date.parse(wire.expires_at) / 1000, params: wire.params });
    expect(verifyEd25519(pub, bytes, Buffer.from(wire.signature, 'base64'))).toBe(true);
    expect(m.inserted).toHaveLength(1);
    expect(audit.append).toHaveBeenCalledWith(m, expect.objectContaining({ action: 'agent.auto_quarantine_restore_issued', targetId: ROW_ID,
      payload: expect.objectContaining({ quarantineId: QID, sha256: SHA, reason: input.reason, commandId: r.command.id }) }));
    // Looked up by tenant AND device.
    const lookup = m.queries.find((q: any) => q.sql.includes('FROM agent_auto_quarantine q'));
    expect(lookup.params).toEqual([TENANT, DEVICE, QID]);
  });

  it('requires a reason (400)', async () => {
    const { service, m } = restoreHarness();
    await expect(service.issueAutoQuarantineRestore(m, { ...input, reason: ' ' })).rejects.toMatchObject({ status: 400 });
  });

  it('refuses an id this device never reported (404) and a failed attempt (409)', async () => {
    const none = restoreHarness({ item: null });
    await expect(none.service.issueAutoQuarantineRestore(none.m, input)).rejects.toMatchObject({ status: 404 });
    const failed = restoreHarness({ item: { id: ROW_ID, outcome: 'failed', quarantine_id: null } });
    await expect(failed.service.issueAutoQuarantineRestore(failed.m, input)).rejects.toMatchObject({ status: 409 });
  });

  it('refuses a second restore while one is open or done (409)', async () => {
    const h = restoreHarness({ open: { id: 'c1', status: 'succeeded' } });
    await expect(h.service.issueAutoQuarantineRestore(h.m, input)).rejects.toMatchObject({ status: 409 });
    expect(h.m.inserted).toHaveLength(0);
  });

  it('refuses when the agent cannot take RESTORE_FILE now (409)', async () => {
    for (const heartbeat of [
      { receivedAt: new Date(Date.now() - 3600_000), moduleHealth: [{ module: 'respond', state: 'healthy' }], supportedCommands: ['RESTORE_FILE'] },
      { receivedAt: new Date(), moduleHealth: [{ module: 'respond', state: 'failed' }], supportedCommands: ['RESTORE_FILE'] },
      { receivedAt: new Date(), moduleHealth: [{ module: 'respond', state: 'healthy' }], supportedCommands: ['QUARANTINE_FILE'] },
    ]) {
      const h = restoreHarness({ heartbeat });
      await expect(h.service.issueAutoQuarantineRestore(h.m, input)).rejects.toMatchObject({ status: 409 });
    }
  });

  it('the route passes path and reason through and returns the command with the item', async () => {
    const commands = { issueAutoQuarantineRestore: jest.fn(async () => ({
      command: { id: 'c-r', type: 'RESTORE_FILE', deviceId: DEVICE, params: { quarantineId: QID }, approvalRef: ROW_ID,
        issuedAt: new Date(), expiresAt: new Date(Date.now() + 60_000), signature: 'c2ln', status: 'queued' },
      item: { id: ROW_ID, outcome: 'quarantined', quarantine_id: QID, file_path: 'C:\\x', file_hash: SHA } })) };
    const c = new AgentFleetController({ manager: {} } as any, {} as any, commands as any);
    const r: any = await c.restore({ tenantId: TENANT, userId: 'op-2' } as any, DEVICE, QID, { reason: 'fp' });
    expect(commands.issueAutoQuarantineRestore).toHaveBeenCalledWith({}, expect.objectContaining({ tenantId: TENANT, deviceId: DEVICE, quarantineId: QID, reason: 'fp', actor: 'op-2' }));
    expect(r).toMatchObject({ type: 'RESTORE_FILE', status: 'queued', quarantine: { automatic: true, quarantine_id: QID, file: { sha256: SHA } } });
  });

  it('the view says whether an item can still be restored', () => {
    const base = { id: ROW_ID, outcome: 'quarantined', quarantine_id: QID };
    expect(autoQuarantineView(base).restorable).toBe(true);
    expect(autoQuarantineView({ ...base, restore_command_id: 'c', restore_status: 'delivered' }).restorable).toBe(false);
    expect(autoQuarantineView({ ...base, restore_command_id: 'c', restore_status: 'failed' }).restorable).toBe(true);
    expect(autoQuarantineView({ ...base, outcome: 'failed', quarantine_id: null }).restorable).toBe(false);
  });
});

// ── Console APIs ────────────────────────────────────────────────────────────

function fleetHarness(rows: Record<string, any[]> = {}, opts: { rotation?: any; keyFails?: boolean } = {}) {
  const calls: Array<{ sql: string; params: any[] }> = [];
  const m: any = {
    query: async (sql: string, params: any[]) => {
      calls.push({ sql, params });
      for (const [k, v] of Object.entries(rows)) if (sql.includes(k)) return v;
      return [];
    },
  };
  const policies = { targetFor: jest.fn(async () => null) };
  const tenantKey = Buffer.alloc(32, 7);
  const keys = {
    rotationFor: jest.fn(async () => opts.rotation ?? null),
    signerFor: jest.fn(async () => { if (opts.keyFails) throw new Error('vault down'); return { publicKeyBytes: () => tenantKey }; }),
  };
  const config = loadAgentControlConfig({ NODE_ENV: 'test' });
  return { service: new AgentFleetService(policies as any, keys as any, config), m, calls, policies, keys, config, tenantKey };
}

const deviceRow = (over: Record<string, any> = {}) => ({
  device_id: DEVICE, hostname: 'qg-lt-0142', platform: 'windows', os_version: '10.0.22631', agent_version: '0.9.0',
  device_group: 'pilot-windows', status: 'active', heartbeat_at: '2026-12-11T09:59:00Z', isolated: false, online: true,
  needs_reenrolment: false, reports_current_key: true,
  module_health: [{ module: 'telemetry', state: 'HEALTH_STATE_HEALTHY', since: 's' }], total: '37', ...over,
});

describe('Agent Fleet console APIs (console-missing-apis.md)', () => {
  it('every query is scoped to the caller\'s tenant ($1)', async () => {
    const { service, m, calls } = fleetHarness({ 'FROM dev WHERE device_id = $4': [deviceRow()] }, { rotation: { state: 'active', newKeySha256: SHA } });
    await service.overview(m, TENANT);
    await service.devices(m, TENANT, {});
    await service.device(m, TENANT, DEVICE);
    await service.autoQuarantines(m, TENANT, {});
    await service.policyHistory(m, TENANT, {});
    await service.policyGroups(m, TENANT);
    await service.releases(m, TENANT, {});
    await service.softwarePackages(m, TENANT);
    await service.rotationPendingDevices(m, TENANT, {});
    expect(calls.length).toBeGreaterThan(10);
    for (const c of calls) {
      expect(c.params[0]).toBe(TENANT);
      expect(c.sql).toMatch(/tenant_id = \$1/);
    }
  });

  it('§1 GET devices: the exact item shape, states, and the stale threshold from AGENT_RESPOND_HEARTBEAT_MAX_AGE_SECONDS', async () => {
    const { service, m, calls, config, tenantKey } = fleetHarness({ 'count(*) OVER ()': [deviceRow()] });
    const r: any = await service.devices(m, TENANT, { q: 'qg-lt', state: 'online', device_group: 'pilot-windows', limit: '1', offset: '0' });
    const { commandKeySha256 } = require('./wire/key-rotation');
    expect(calls[0].params).toEqual([TENANT, config.respondHeartbeatMaxAgeSeconds, commandKeySha256(tenantKey), 'qg-lt', 'online', 'pilot-windows', 1, 0]);
    expect(calls[0].sql).toMatch(/ORDER BY hostname, device_id/);
    expect(r.total).toBe(37);
    expect(r.stale_after_seconds).toBe(300);
    expect(r.items[0]).toEqual({
      device_id: DEVICE, hostname: 'qg-lt-0142', platform: 'windows', os_version: '10.0.22631', agent_version: '0.9.0',
      device_group: 'pilot-windows', status: 'active', last_heartbeat_at: '2026-12-11T09:59:00Z', isolated: false,
      isolation: { isolated: false, source: null, since: null, method: null },
      needs_reenrolment: false, reports_current_key: true,
      module_health: [{ module: 'telemetry', state: 'healthy', detail: '', since: 's' }], states: ['online'],
    });
  });

  it('§1 states: revoked alone; otherwise online or stale, plus isolated and reenrolment_needed', () => {
    const { deviceStates } = require('./wire/fleet-sql');
    expect(deviceStates({ status: 'revoked', online: false, isolated: true, needs_reenrolment: true })).toEqual(['revoked']);
    expect(deviceStates({ status: 'active', online: false, isolated: true, needs_reenrolment: true })).toEqual(['stale', 'isolated', 'reenrolment_needed']);
    expect(deviceStates({ status: 'active', online: true })).toEqual(['online']);
  });

  it('§1 isolation: the heartbeat report, else the newest isolate / release command (wire/isolation.ts)', async () => {
    const { FLEET_DEVICES_CTE, FLEET_COUNTS_SQL, DEVICE_LIST_SQL, FLEET_DEVICE_SQL, deviceView } = require('./wire/fleet-sql');
    const { ISOLATION_COLUMNS, LAST_ISOLATION_COMMAND_JOIN, DEVICE_ISOLATION_SQL } = require('./wire/isolation');
    // One definition for the list, the overview count, one device and the revoke warning.
    for (const sql of [FLEET_DEVICES_CTE, FLEET_COUNTS_SQL, DEVICE_LIST_SQL, FLEET_DEVICE_SQL, DEVICE_ISOLATION_SQL]) {
      expect(sql).toContain(ISOLATION_COLUMNS);
      expect(sql).toContain(LAST_ISOLATION_COMMAND_JOIN);
    }
    expect(ISOLATION_COLUMNS).toMatch(/WHEN coalesce\(h\.isolation_reported, false\) THEN h\.isolated/);
    expect(LAST_ISOLATION_COMMAND_JOIN).toMatch(/status = 'succeeded'[\s\S]*'ISOLATE_ENDPOINT', 'RELEASE_ISOLATION'[\s\S]*ORDER BY c\.finished_at DESC/);
    const reported = deviceView(deviceRow({ isolated: true, isolation_source: 'heartbeat',
      isolated_since: new Date('2026-12-11T09:30:00Z'), isolation_method: 'wfp' }));
    expect(reported).toMatchObject({ isolated: true, states: ['online', 'isolated'],
      isolation: { isolated: true, source: 'heartbeat', since: '2026-12-11T09:30:00.000Z', method: 'wfp' } });
    const derived = deviceView(deviceRow({ isolated: true, isolation_source: 'commands', isolated_since: '2026-12-11T09:00:00Z', isolation_method: null }));
    expect(derived).toMatchObject({ isolated: true, isolation: { source: 'commands', method: null } });
    expect(deviceView(deviceRow({ isolation_method: 'iptables' })).isolation.method).toBeNull();
  });

  it('§1 current key: the active rotation\'s new key; unknown key gives null, not a guess', async () => {
    const rot = fleetHarness({}, { rotation: { state: 'active', newKeySha256: SHA } });
    await rot.service.devices(rot.m, TENANT, {});
    expect(rot.calls[0].params[2]).toBe(SHA);
    const down = fleetHarness({}, { keyFails: true });
    await down.service.devices(down.m, TENANT, {});
    expect(down.calls[0].params[2]).toBe('');
  });

  it('refuses bad query values with 400 naming the parameter, before any SQL', async () => {
    const { service, m, calls } = fleetHarness();
    for (const q of [{ state: 'gone' }, { device_group: 'Bad Group' }, { device_group: '-' }, { limit: '0' }, { limit: '501' },
      { offset: '-1' }, { q: 'x'.repeat(201) }, { q: 'a\nb' }, { state: ['online', 'stale'] }]) {
      await expect(service.devices(m, TENANT, q)).rejects.toMatchObject({ status: 400 });
    }
    await expect(service.releases(m, TENANT, { kind: 'ARTIFACT_KIND_SOFTWARE_PACKAGE' })).rejects.toMatchObject({ status: 400 });
    await expect(service.autoQuarantines(m, TENANT, { outcome: 'restored' })).rejects.toMatchObject({ status: 400 });
    await expect(service.policyVersion(m, TENANT, '1 OR 1=1')).rejects.toMatchObject({ status: 400 });
    expect(calls).toHaveLength(0);
  });

  it('§2 GET fleet/overview: the exact shape; versions highest first', async () => {
    const { service, m } = fleetHarness({
      'AS reenrolment_needed': [{ total: 37, online: 33, stale: 3, isolated: 1, revoked: 1, reenrolment_needed: 0 }],
      'jsonb_array_elements(dev.module_health)': [{ module: 'prevent', state: 'healthy', devices: 30 }, { module: 'prevent', state: 'degraded', devices: 2 }],
      'agent_version AS version': [{ version: '0.8.2', devices: 2 }, { version: '0.10.0', devices: 1 }, { version: '0.9.0', devices: 34 }],
      'FROM agent_auto_quarantine': [{ outcome: 'quarantined', n: 4 }],
      "raw_event -> 'auto_quarantine'": [{ status: 'rate_limited', n: 2 }, { status: 'quarantined', n: 4 }],
    });
    const r: any = await service.overview(m, TENANT);
    expect(r).toMatchObject({
      stale_after_seconds: 300, total: 37, states: { online: 33, stale: 3, isolated: 1, revoked: 1, reenrolment_needed: 0 },
      modules: [{ module: 'prevent', states: { healthy: 30, degraded: 2 } }],
      agent_versions: [{ version: '0.10.0', devices: 1 }, { version: '0.9.0', devices: 34 }, { version: '0.8.2', devices: 2 }],
    });
    expect(Number.isNaN(Date.parse(r.generated_at))).toBe(false);
    expect(r.auto_quarantine_24h).toEqual({ quarantined: 4, failed: 0, detections: { rate_limited: 2, quarantined: 4 } });
  });

  it('§3 GET policies/:version: section names and parsed content; 404 unknown', async () => {
    const { service, m } = fleetHarness({ 'version = $2::bigint': [{ version: '7', device_group: 'pilot-linux',
      sections: { posture: '{"interval_minutes":30}', telemetry: '{"enabled":true}' }, created_by: 'op', created_at: 'c' }] });
    expect(await service.policyVersion(m, TENANT, '7')).toEqual({ version: '7', device_group: 'pilot-linux', sections: ['posture', 'telemetry'],
      created_by: 'op', created_at: 'c', content: { posture: { interval_minutes: 30 }, telemetry: { enabled: true } } });
    const none = fleetHarness();
    await expect(none.service.policyVersion(none.m, TENANT, '8')).rejects.toMatchObject({ status: 404 });
  });

  it('policy target by group: the group\'s own policy, or the inherited default, with content', async () => {
    const { service, m, policies } = fleetHarness();
    policies.targetFor.mockResolvedValue({ version: '3', deviceGroup: null, sections: { prevent: '{"auto_quarantine":{"enabled":true}}' }, createdBy: 'op', createdAt: 'c' });
    const r: any = await service.policyFor(m, TENANT, { device_group: 'pilot-win' });
    expect(policies.targetFor).toHaveBeenCalledWith(m, TENANT, 'pilot-win');
    expect(r).toMatchObject({ version: '3', device_group: null, requested_device_group: 'pilot-win', inherited: true, sections: ['prevent'],
      content: { prevent: { auto_quarantine: { enabled: true } } } });
    policies.targetFor.mockResolvedValue(null);
    await expect(service.policyFor(m, TENANT, {})).rejects.toMatchObject({ status: 404 });
  });

  it('§4 GET artifacts and §5 GET software-packages: the exact item shapes', async () => {
    const { service, m, calls } = fleetHarness({
      'FROM agent_artifact_release': [{ kind: 'ARTIFACT_KIND_RULE_BUNDLE', version: '2026.12.11.1', platform: 'any', arch: 'any', sha256: SHA, size: '18342', published_by: 'op', published_at: 'p' }],
      'FROM agent_software_package': [{ software_id: '7zip-24.08', platform: 'windows', arch: 'any', format: 'msi', sha256: SHA, size: '1592832',
        product: { name: '7-Zip', version: '24.08', publisher: 'Igor Pavlov' }, msi_product_code: '{X}', published_by: 'op', published_at: 'p' }],
    });
    expect(await service.releases(m, TENANT, { kind: 'ARTIFACT_KIND_RULE_BUNDLE' })).toEqual({ items: [{ kind: 'ARTIFACT_KIND_RULE_BUNDLE',
      version: '2026.12.11.1', platform: 'any', arch: 'any', sha256: SHA, size: 18342, created_by: 'op', created_at: 'p' }] });
    expect(calls[0].params.slice(0, 2)).toEqual([TENANT, 'ARTIFACT_KIND_RULE_BUNDLE']);
    expect(calls[0].sql).toMatch(/ORDER BY published_at DESC/);
    expect(await service.softwarePackages(m, TENANT)).toEqual({ items: [{ software_id: '7zip-24.08', platform: 'windows', arch: 'any', format: 'msi',
      sha256: SHA, size: 1592832, product: { name: '7-Zip', version: '24.08', publisher: 'Igor Pavlov' }, msi_product_code: '{X}', created_by: 'op', created_at: 'p' }] });
  });

  it('§6 rotation pending devices: 404 without an active rotation; the exact item shape', async () => {
    const none = fleetHarness();
    await expect(none.service.rotationPendingDevices(none.m, TENANT, {})).rejects.toMatchObject({ status: 404 });
    const { service, m } = fleetHarness({ 'JOIN rot ON true': [{ device_id: DEVICE, hostname: 'h', reported_sha256: 'cd'.repeat(32),
      last_heartbeat_at: 'l', needs_reenrolment: false, total: '1' }] }, { rotation: { state: 'active', newKeySha256: SHA } });
    const r: any = await service.rotationPendingDevices(m, TENANT, {});
    expect(r.items).toEqual([{ device_id: DEVICE, hostname: 'h', reported_sha256: 'cd'.repeat(32), last_heartbeat_at: 'l', needs_reenrolment: false }]);
  });

  it('§7 the commands list carries response_action_key (null when the command has no action)', async () => {
    const A = '66666666-6666-4666-8666-666666666666';
    const { service, m } = fleetHarness({ 'FROM response_action': [{ id: A, action_key: 'RESP-ISO-1' }] });
    const commands = { listForDevice: jest.fn(async () => [
      { id: 'c1', type: 'ISOLATE_ENDPOINT', deviceId: DEVICE, params: {}, approvalRef: GATE_REF, issuedAt: new Date(), expiresAt: new Date(), signature: 's', status: 'succeeded', responseActionId: A },
      { id: 'c2', type: 'SCAN_PATH', deviceId: DEVICE, params: {}, approvalRef: '', issuedAt: new Date(), expiresAt: new Date(), signature: 's', status: 'queued', responseActionId: null },
    ]) };
    const c = new AgentControlAdminController({ manager: m } as any, {} as any, commands as any, {} as any, {} as any, {} as any, {} as any,
      undefined, undefined, undefined, undefined, undefined, undefined, service);
    const r: any = await c.listCommands({ tenantId: TENANT } as any, DEVICE);
    expect(r.items.map((i: any) => i.response_action_key)).toEqual(['RESP-ISO-1', null]);
  });

  it('device detail: 404 for an unknown device; recent commands with results and automatic quarantines', async () => {
    const empty = fleetHarness();
    await expect(empty.service.device(empty.m, TENANT, DEVICE)).rejects.toMatchObject({ status: 404 });
    const { service, m, policies } = fleetHarness({
      'FROM dev WHERE device_id = $4': [deviceRow({ device_group: 'pilot', policy_version_applied: '6' })],
      'FROM agent_command WHERE tenant_id = $1 AND device_id = $2': [{ id: 'c1', type: 'ISOLATE_ENDPOINT', params: {}, status: 'succeeded',
        result: { status: 'succeeded', detail: 'isolated' }, issued_by: 'dispatcher', issued_at: 'i' }],
      'FROM agent_auto_quarantine q': [{ id: ROW_ID, outcome: 'quarantined', quarantine_id: QID, file_path: 'C:\\x', file_hash: SHA, detection: 'SIQ.Hash.Blocklist' }],
    });
    policies.targetFor.mockResolvedValue({ version: '7', deviceGroup: 'pilot' });
    const r: any = await service.device(m, TENANT, DEVICE, { commands: '5' });
    expect(policies.targetFor).toHaveBeenCalledWith(m, TENANT, 'pilot');
    expect(r.policy).toEqual({ target_version: '7', target_device_group: 'pilot', applied_version: '6' });
    expect(r.recent_commands[0]).toMatchObject({ id: 'c1', type: 'ISOLATE_ENDPOINT', status: 'succeeded', result: { detail: 'isolated' }, response_action_key: null });
    expect(r.auto_quarantines[0]).toMatchObject({ automatic: true, quarantine_id: QID, file: { path: 'C:\\x', sha256: SHA }, detection: { name: 'SIQ.Hash.Blocklist' } });
  });

  it('versions compare numerically', () => {
    const { compareVersionsDesc } = require('./wire/fleet-sql');
    expect(['0.9.0', '0.10.0', '0.9.1', 'v1.0.0', 'dev'].sort(compareVersionsDesc)).toEqual(['v1.0.0', '0.10.0', '0.9.1', '0.9.0', 'dev']);
  });

  it('the admin policy list pages through the fleet service when it is wired', async () => {
    const fleet = { policyHistory: jest.fn(async () => ({ items: [], total: 0, limit: 50, offset: 0, next_offset: null })) };
    const c = new AgentControlAdminController({ manager: {} } as any, {} as any, {} as any, {} as any, {} as any, {} as any, {} as any,
      undefined, undefined, undefined, undefined, undefined, undefined, fleet as any);
    await c.listPolicies({ tenantId: TENANT } as any, { device_group: '-' });
    expect(fleet.policyHistory).toHaveBeenCalledWith({}, TENANT, { device_group: '-' });
  });

  it('every fleet route has a capability; reads need endpoint:read, the restore response:execute', () => {
    const src = readFileSync(join(__dirname, 'agent-fleet.controller.ts'), 'utf8');
    const routes = [...src.matchAll(/@(Get|Post)\('([^']+)'\)\s*\n\s*@Requires\('([^']+)'\)/g)].map((x) => [x[1], x[2], x[3]]);
    const all = [...src.matchAll(/@(Get|Post)\('/g)];
    expect(routes.length).toBe(all.length);
    for (const [method, , cap] of routes) expect(cap).toBe(method === 'Post' ? 'response:execute' : 'endpoint:read');
    const paths = routes.map((r) => r[1]);
    for (const path of ['fleet/overview', 'devices', 'fleet/devices/:deviceId', 'quarantines', 'devices/:deviceId/quarantines',
      'devices/:deviceId/quarantines/:quarantineId/restore', 'policies/target', 'policies/:version', 'policy-groups', 'artifacts',
      'software-packages', 'command-key/rotations/active/devices']) {
      expect(paths).toContain(path);
    }
    // policies/target must be declared before policies/:version.
    expect(paths.indexOf('policies/target')).toBeLessThan(paths.indexOf('policies/:version'));
    // Every handler uses the principal's tenant, never one from the request.
    expect(src).not.toMatch(/tenant_?[iI]d['"]?\s*[:=]\s*(query|body)/);
  });
});

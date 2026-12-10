import { createHash, generateKeyPairSync } from 'crypto';
import { existsSync, mkdtempSync, readdirSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { AgentKeyRotationService } from './agent-key-rotation.service';
import { AgentPolicyService } from './agent-policy.service';
import { loadAgentControlConfig } from './agent-control.config';
import { CommandKeyService, CommandKeyUnavailableError, DeviceKeyRefusedError } from './keys/command-key.service';
import { FileCommandKeyProvider } from './keys/providers';
import { hasSigningDomain, policySigningBytes } from './wire/canonical';
import {
  GOLDEN_KEY_ROTATION, GOLDEN_KEY_ROTATION_BYTES, KEY_ROTATION_GRACE_SECONDS, chooseDeviceKey, commandKeySha256,
  keyRotationSigningBytes, parseReportedKeySha256, rotationSchedule, tenantKeyChoice,
} from './wire/key-rotation';
import type { KeyRotationRow } from './wire/key-rotation';
import * as SQL from './wire/key-rotation-sql';
import { verifyCommandSignature } from './wire/sigkey';

const TENANT = '11111111-1111-4111-8111-111111111111';
const DEV_OLD = 'DEV-AAAAAAAAAAAAAAAA';
const DEV_NEW = 'DEV-BBBBBBBBBBBBBBBB';
const DEV_SILENT = 'DEV-CCCCCCCCCCCCCCCC';

describe('key_rotation signing bytes (SR-22)', () => {
  it('matches the golden vector byte for byte and carries a signing domain', () => {
    const b = keyRotationSigningBytes(GOLDEN_KEY_ROTATION.deviceId, Buffer.from(GOLDEN_KEY_ROTATION.newPublicKeyHex, 'hex'), GOLDEN_KEY_ROTATION.notBefore);
    expect(b.toString('utf8')).toBe(GOLDEN_KEY_ROTATION_BYTES);
    expect(hasSigningDomain(b)).toBe(true);
  });

  it('binds the device, the new key and not_before', () => {
    const key = Buffer.from(GOLDEN_KEY_ROTATION.newPublicKeyHex, 'hex');
    const base = keyRotationSigningBytes('DEV-1', key, 1765281600);
    expect(keyRotationSigningBytes('DEV-2', key, 1765281600).equals(base)).toBe(false);
    expect(keyRotationSigningBytes('DEV-1', Buffer.alloc(32, 1), 1765281600).equals(base)).toBe(false);
    expect(keyRotationSigningBytes('DEV-1', key, 1765281601).equals(base)).toBe(false);
    expect(() => keyRotationSigningBytes('DEV-1', key, 1.5)).toThrow();
    expect(() => keyRotationSigningBytes('', key, 1)).toThrow();
  });

  it('parses command_key_sha256 strictly', () => {
    const h = 'ab'.repeat(32);
    expect(parseReportedKeySha256(h)).toBe(h);
    expect(parseReportedKeySha256(h.toUpperCase())).toBe(h);
    for (const bad of [undefined, null, 1, '', 'ab', `${h}0`, 'zz'.repeat(32)]) expect(parseReportedKeySha256(bad)).toBeNull();
  });
});

describe('per-device key choice (SR-22)', () => {
  const nb = new Date('2026-12-10T12:00:00Z');
  const rot = (state: 'active' | 'completed' = 'active'): KeyRotationRow => ({
    id: 'r1', state, provider: 'file', oldKeyRef: 'file:default', oldKeySha256: 'a'.repeat(64),
    newKeyRef: 'file:t/x', newKeySha256: 'b'.repeat(64), newPublicKey: Buffer.alloc(32, 2),
    notBefore: nb, graceEndsAt: new Date(nb.getTime() + KEY_ROTATION_GRACE_SECONDS * 1000),
  });
  const old = { reportedSha256: 'a'.repeat(64), needsReenrolment: false };
  const neu = { reportedSha256: 'b'.repeat(64), needsReenrolment: false };
  const at = (sec: number) => new Date(nb.getTime() + sec * 1000);

  it('without a rotation: the tenant key', () => {
    expect(chooseDeviceKey(null, null, at(0))).toEqual({ key: 'tenant' });
    expect(tenantKeyChoice(null, at(0))).toBe('tenant');
  });

  it('before not_before: the OLD key for everyone, the notice for anyone not on the new key', () => {
    expect(chooseDeviceKey(rot(), old, at(-1))).toEqual({ key: 'old', validUntil: rot().graceEndsAt, sendRotation: true });
    expect(chooseDeviceKey(rot(), null, at(-1))).toMatchObject({ key: 'old', sendRotation: true });
    expect(chooseDeviceKey(rot(), neu, at(-1))).toMatchObject({ key: 'old', sendRotation: false });
    expect(tenantKeyChoice(rot(), at(-1))).toBe('old');
  });

  it('during the grace period: NEW for devices reporting it, OLD (plus the notice) for the rest', () => {
    expect(chooseDeviceKey(rot(), neu, at(0))).toEqual({ key: 'new', validUntil: null, sendRotation: false });
    expect(chooseDeviceKey(rot(), old, at(0))).toMatchObject({ key: 'old', sendRotation: true });
    expect(chooseDeviceKey(rot(), old, at(KEY_ROTATION_GRACE_SECONDS - 1))).toMatchObject({ key: 'old' });
    expect(tenantKeyChoice(rot(), at(0))).toBe('new');
  });

  it('after the grace period (swept or not): NEW for devices reporting it, nothing for the rest', () => {
    for (const r of [rot('active'), rot('completed')]) {
      expect(chooseDeviceKey(r, neu, at(KEY_ROTATION_GRACE_SECONDS))).toMatchObject({ key: 'new' });
      expect(chooseDeviceKey(r, old, at(KEY_ROTATION_GRACE_SECONDS)).key).toBe('refuse');
      expect(chooseDeviceKey(r, null, at(KEY_ROTATION_GRACE_SECONDS)).key).toBe('refuse');
    }
    expect(chooseDeviceKey(rot('completed'), { ...neu, needsReenrolment: true }, at(KEY_ROTATION_GRACE_SECONDS * 2)).key).toBe('refuse');
  });

  it('schedules not_before in whole seconds within bounds', () => {
    const s = rotationSchedule(new Date(1765281600_250), 3600);
    expect(s.notBefore.getTime()).toBe((1765281601 + 3600) * 1000);
    expect(s.graceEndsAt.getTime() - s.notBefore.getTime()).toBe(86400_000);
    expect(() => rotationSchedule(new Date(), 59)).toThrow(RangeError);
    expect(() => rotationSchedule(new Date(), 31 * 86400)).toThrow(RangeError);
  });
});

/**
 * An in-memory stand-in for the two tables, answering exactly the statements
 * in wire/key-rotation-sql.ts (the Postgres self-check runs the same SQL
 * against the real migration).
 */
function fakeDb(agents: string[]) {
  const rotations: any[] = [];
  const devices = new Map<string, any>();
  const queries: string[] = [];
  let failInsertWith23505 = false;
  const dev = (id: string) => {
    if (!devices.has(id)) {
      devices.set(id, { reported_sha256: null, needs_reenrolment: false, rotation_id: null, rotation_signature: null, flagged_at: null });
    }
    return devices.get(id);
  };
  const pick = (r: any) => r && ({ ...r });
  const manager: any = {
    query: async (sql: string, p: any[] = []) => {
      queries.push(sql);
      switch (sql) {
        case SQL.KEY_ROTATION_LOCK_SQL: return [{}];
        case SQL.KEY_ROTATION_CURRENT_SQL: {
          const active = rotations.find((r) => r.state === 'active');
          const latest = [...rotations].reverse().find((r) => r.state === 'completed');
          return [pick(active ?? latest)].filter(Boolean);
        }
        case SQL.KEY_ROTATION_ACTIVE_SQL: return rotations.filter((r) => r.state === 'active').map(pick);
        case SQL.KEY_ROTATION_INSERT_SQL: {
          if (failInsertWith23505 || rotations.some((r) => r.state === 'active')) throw Object.assign(new Error('duplicate'), { code: '23505' });
          const nb = new Date(p[7]);
          const row = {
            id: `rot-${rotations.length + 1}`, tenant_id: p[0], state: 'active', provider: p[1], old_key_ref: p[2], old_key_sha256: p[3],
            new_key_ref: p[4], new_key_sha256: p[5], new_public_key: Buffer.from(p[6], 'base64').toString('hex'), not_before: nb.toISOString(),
            grace_ends_at: new Date(nb.getTime() + 86400_000).toISOString(), created_by: p[8],
          };
          // The migration's CHECK: the stored hash is the hash of the stored key.
          if (createHash('sha256').update(Buffer.from(p[6], 'base64')).digest('hex') !== p[5]) throw new Error('new_key_ck');
          rotations.push(row);
          return [pick(row)];
        }
        case SQL.KEY_ROTATION_DUE_SQL:
          return rotations.filter((r) => r.state === 'active' && new Date(r.grace_ends_at) <= new Date(p[1])).map(pick);
        case SQL.KEY_ROTATION_FLAG_DEVICES_SQL: {
          const out: any[] = [];
          for (const id of agents) {
            const d = dev(id);
            if (d.reported_sha256 !== p[3] && !d.needs_reenrolment) {
              Object.assign(d, { needs_reenrolment: true, flagged_at: p[2], flagged_rotation_id: p[1] });
              out.push({ device_id: id });
            }
          }
          return out;
        }
        case SQL.KEY_ROTATION_COMPLETE_SQL: {
          const r = rotations.find((x) => x.id === p[1] && x.state === 'active');
          if (!r) return [];
          Object.assign(r, { state: 'completed', completed_at: p[2], devices_flagged: p[3] });
          return [{ id: r.id }];
        }
        case SQL.DEVICE_KEY_STATE_SQL: return devices.has(p[1]) ? [pick(devices.get(p[1]))] : [];
        case SQL.DEVICE_KEY_REPORT_SQL: dev(p[1]).reported_sha256 = p[2]; return [];
        case SQL.DEVICE_KEY_NOTICE_SQL: Object.assign(dev(p[1]), { rotation_id: p[2], rotation_signature: p[3] }); return [];
        case SQL.DEVICE_KEY_ENROLLED_SQL:
          Object.assign(dev(p[1]), { reported_sha256: p[2], needs_reenrolment: false, flagged_at: null, rotation_id: null, rotation_signature: null });
          return [];
        case SQL.KEY_ROTATION_PROGRESS_SQL: {
          const ds = agents.map(dev);
          return [{ devices: ds.length, reporting_new_key: ds.filter((d) => d.reported_sha256 === p[1]).length,
            needs_reenrolment: ds.filter((d) => d.needs_reenrolment).length }];
        }
        case SQL.KEY_ROTATION_LIST_SQL: return rotations.map(pick).reverse();
        default: throw new Error(`unexpected SQL: ${sql.slice(0, 80)}`);
      }
    },
  };
  return { manager, rotations, devices, queries, failNextInsert: () => { failInsertWith23505 = true; } };
}

function setup() {
  const dir = mkdtempSync(join(tmpdir(), 'siq-rot-'));
  const keyFile = join(dir, 'command.pem');
  writeFileSync(keyFile, generateKeyPairSync('ed25519').privateKey.export({ format: 'pem', type: 'pkcs8' }) as string);
  const config = loadAgentControlConfig({ NODE_ENV: 'test', AGENT_COMMAND_KEY_FILE: keyFile });
  const provider = new FileCommandKeyProvider({ file: keyFile, production: false, rotationDir: config.commandKey.rotationDir });
  const keys = new CommandKeyService(config, provider);
  const audit = { append: jest.fn(async (_m: any, e: any) => e) };
  const rotations = new AgentKeyRotationService(keys, audit as any, config);
  const db = fakeDb([DEV_OLD, DEV_NEW, DEV_SILENT]);
  return { dir, config, provider, keys, audit, rotations, db };
}

const actions = (audit: any) => audit.append.mock.calls.map((c: any[]) => c[1].action);

describe('AgentKeyRotationService (SR-22, file provider)', () => {
  it('signs with the tenant key until a rotation exists', async () => {
    const { keys, db, provider } = setup();
    const tenantKey = (await provider.signerFor(TENANT)).publicKeyBytes();
    const d = await keys.signerForDevice(db.manager, TENANT, DEV_OLD);
    expect(d.signer.publicKeyBytes()).toEqual(tenantKey);
    expect(d.validUntil).toBeNull();
    expect((await keys.tenantSigner(db.manager, TENANT)).publicKeyBytes()).toEqual(tenantKey);
  });

  it('runs a rotation through before, during and after the grace period', async () => {
    const { keys, audit, rotations, db, provider, config } = setup();
    const oldKey = (await provider.signerFor(TENANT)).publicKeyBytes();
    const oldSha = commandKeySha256(oldKey);
    const t0 = new Date('2026-12-10T10:00:00.400Z');

    const started = await rotations.start(db.manager, TENANT, 'user-1', {}, t0);
    // Default not_before: now + 1 h, whole seconds.
    expect(new Date(started.not_before).getTime()).toBe(Math.ceil(t0.getTime() / 1000) * 1000 + 3600_000);
    expect(started.old_key_sha256).toBe(oldSha);
    expect(started.new_key_sha256).not.toBe(oldSha);
    const newKey = Buffer.from(started.new_public_key, 'base64');
    expect(commandKeySha256(newKey)).toBe(started.new_key_sha256);
    expect(readdirSync(join(config.commandKey.rotationDir, TENANT))).toHaveLength(1);
    const startAudit = audit.append.mock.calls[0][1];
    expect(startAudit).toMatchObject({ action: 'agent.command_key_rotation_started', actor: 'user-1', tenantId: TENANT });
    expect(startAudit.payload).toMatchObject({ oldKeySha256: oldSha, newKeySha256: started.new_key_sha256, provider: 'file' });
    expect(JSON.stringify(startAudit)).not.toMatch(/PRIVATE KEY/);
    const notBefore = new Date(started.not_before);
    const graceEnd = new Date(started.grace_ends_at);

    // Agents report what they hold.
    await rotations.recordReported(db.manager, TENANT, DEV_OLD, oldSha);
    await rotations.recordReported(db.manager, TENANT, DEV_NEW, oldSha);
    await rotations.recordReported(db.manager, TENANT, DEV_SILENT, 'not-a-hash');
    expect(db.devices.has(DEV_SILENT)).toBe(false);

    // ── Before not_before: everything with the OLD key; signed notice for each device.
    const before = new Date(notBefore.getTime() - 1000);
    for (const id of [DEV_OLD, DEV_NEW, DEV_SILENT]) {
      const d = await keys.signerForDevice(db.manager, TENANT, id, before);
      expect(d.signer.publicKeyBytes()).toEqual(oldKey);
      expect(d.validUntil).toEqual(graceEnd);
    }
    expect((await keys.tenantSigner(db.manager, TENANT, before)).publicKeyBytes()).toEqual(oldKey);
    const notice = await rotations.noticeFor(db.manager, TENANT, DEV_OLD, before);
    expect(notice).toEqual({ new_public_key: newKey.toString('base64'), not_before: String(notBefore.getTime() / 1000), signature: expect.any(String) });
    const tbs = keyRotationSigningBytes(DEV_OLD, newKey, notBefore.getTime() / 1000);
    expect(verifyCommandSignature(oldKey, tbs, Buffer.from(notice!.signature, 'base64'))).toBe(true);
    expect(verifyCommandSignature(newKey, tbs, Buffer.from(notice!.signature, 'base64'))).toBe(false);
    // Another device's notice is bound to that device.
    const other = await rotations.noticeFor(db.manager, TENANT, DEV_SILENT, before);
    expect(verifyCommandSignature(oldKey, tbs, Buffer.from(other!.signature, 'base64'))).toBe(false);
    // Signed once per device: the next poll reuses the stored signature.
    const original = keys.signerForRotationKey.bind(keys);
    let loads = 0;
    keys.signerForRotationKey = (async (...a: Parameters<typeof original>) => { loads += 1; return original(...a); }) as any;
    expect(await rotations.noticeFor(db.manager, TENANT, DEV_OLD, before)).toEqual(notice);
    expect(loads).toBe(0);
    keys.signerForRotationKey = original;

    // The agent switches at not_before and reports the new key.
    await rotations.recordReported(db.manager, TENANT, DEV_NEW, started.new_key_sha256.toUpperCase());

    // ── During the grace period.
    const during = new Date(notBefore.getTime() + 3600_000);
    const dNew = await keys.signerForDevice(db.manager, TENANT, DEV_NEW, during);
    expect(dNew.signer.publicKeyBytes()).toEqual(newKey);
    expect(dNew.validUntil).toBeNull();
    expect(await rotations.noticeFor(db.manager, TENANT, DEV_NEW, during)).toBeNull();
    const dOld = await keys.signerForDevice(db.manager, TENANT, DEV_OLD, during);
    expect(dOld.signer.publicKeyBytes()).toEqual(oldKey);
    expect(dOld.validUntil).toEqual(graceEnd);
    expect(await rotations.noticeFor(db.manager, TENANT, DEV_OLD, during)).toEqual(notice);
    // New enrolments pin the new key from not_before on.
    expect((await keys.tenantSigner(db.manager, TENANT, during)).publicKeyBytes()).toEqual(newKey);
    const progress = await rotations.list(db.manager, TENANT);
    expect(progress.active?.progress).toEqual({ devices: 3, reportingNewKey: 1, needsReenrolment: 0 });

    // The sweep does nothing before the grace period ends.
    expect(await rotations.sweepTenant(db.manager, TENANT, during)).toEqual({ retired: null, flagged: [] });

    // ── After the grace period: flag, retire, audit.
    const after = new Date(graceEnd.getTime() + 1000);
    // Even before the sweep runs, nothing is signed with the old key any more.
    await expect(keys.signerForDevice(db.manager, TENANT, DEV_OLD, after)).rejects.toBeInstanceOf(DeviceKeyRefusedError);
    const swept = await rotations.sweepTenant(db.manager, TENANT, after);
    expect(swept).toEqual({ retired: started.id, flagged: [DEV_OLD, DEV_SILENT] });
    expect(db.rotations[0]).toMatchObject({ state: 'completed', devices_flagged: 2 });
    expect(actions(audit)).toEqual(['agent.command_key_rotation_started', 'agent.command_key_reenrolment_required', 'agent.command_key_retired']);
    const flagAudit = audit.append.mock.calls[1][1];
    expect(flagAudit.payload).toMatchObject({ count: 2, deviceIds: [DEV_OLD, DEV_SILENT] });
    expect(audit.append.mock.calls[2][1].payload).toMatchObject({ oldKeySha256: oldSha, devicesFlagged: 2 });
    // Idempotent.
    expect(await rotations.sweepTenant(db.manager, TENANT, new Date(after.getTime() + 60_000))).toEqual({ retired: null, flagged: [] });
    expect(actions(audit)).toHaveLength(3);

    expect((await keys.signerForDevice(db.manager, TENANT, DEV_NEW, after)).signer.publicKeyBytes()).toEqual(newKey);
    for (const id of [DEV_OLD, DEV_SILENT]) {
      await expect(keys.signerForDevice(db.manager, TENANT, id, after)).rejects.toBeInstanceOf(DeviceKeyRefusedError);
      expect(await rotations.noticeFor(db.manager, TENANT, id, after)).toBeNull();
    }
    // A flagged device that later reports the new key stays refused until it re-enrols.
    await rotations.recordReported(db.manager, TENANT, DEV_OLD, started.new_key_sha256);
    await expect(keys.signerForDevice(db.manager, TENANT, DEV_OLD, after)).rejects.toBeInstanceOf(DeviceKeyRefusedError);
    // Re-enrolment pins the tenant key (the new one) and clears the flag.
    const enrolKey = (await keys.tenantSigner(db.manager, TENANT, after)).publicKeyBytes();
    expect(enrolKey).toEqual(newKey);
    await keys.recordEnrolledKey(db.manager, TENANT, DEV_OLD, enrolKey, after);
    expect((await keys.signerForDevice(db.manager, TENANT, DEV_OLD, after)).signer.publicKeyBytes()).toEqual(newKey);
  });

  it('a device that never rotates is signed for with the old key until the grace period ends, then refused', async () => {
    const { keys, rotations, db, provider } = setup();
    const oldKey = (await provider.signerFor(TENANT)).publicKeyBytes();
    const r = await rotations.start(db.manager, TENANT, 'u', { not_before_in_seconds: 60 }, new Date('2026-12-10T00:00:00Z'));
    await rotations.recordReported(db.manager, TENANT, DEV_OLD, commandKeySha256(oldKey));
    const graceEnd = new Date(r.grace_ends_at).getTime();
    for (const t of [new Date(r.not_before).getTime() - 1, new Date(r.not_before).getTime(), graceEnd - 1000]) {
      expect((await keys.signerForDevice(db.manager, TENANT, DEV_OLD, new Date(t))).signer.publicKeyBytes()).toEqual(oldKey);
      expect(await rotations.noticeFor(db.manager, TENANT, DEV_OLD, new Date(t))).not.toBeNull();
    }
    await expect(keys.signerForDevice(db.manager, TENANT, DEV_OLD, new Date(graceEnd))).rejects.toThrow(/re-enrol/);
    await rotations.sweepTenant(db.manager, TENANT, new Date(graceEnd));
    expect(db.devices.get(DEV_OLD)).toMatchObject({ needs_reenrolment: true });
  });

  it('refuses a concurrent rotation (409) without creating a key, and maps a unique-index race to 409', async () => {
    const { rotations, db, config } = setup();
    await rotations.start(db.manager, TENANT, 'u');
    await expect(rotations.start(db.manager, TENANT, 'v')).rejects.toMatchObject({ status: 409 });
    expect(readdirSync(join(config.commandKey.rotationDir, TENANT))).toHaveLength(1);
    expect(db.queries.filter((q) => q === SQL.KEY_ROTATION_LOCK_SQL)).toHaveLength(2);

    const s2 = setup();
    s2.db.failNextInsert();
    await expect(s2.rotations.start(s2.db.manager, TENANT, 'u')).rejects.toMatchObject({ status: 409 });
  });

  it('a second rotation after the first completes rotates from the previous new key', async () => {
    const { keys, rotations, db } = setup();
    const t0 = new Date('2026-12-01T00:00:00Z');
    const first = await rotations.start(db.manager, TENANT, 'u', {}, t0);
    const done = new Date(new Date(first.grace_ends_at).getTime() + 1000);
    await rotations.sweepTenant(db.manager, TENANT, done);
    const second = await rotations.start(db.manager, TENANT, 'u', {}, done);
    expect(second.old_key_sha256).toBe(first.new_key_sha256);
    expect(db.rotations[1].old_key_ref).toBe(db.rotations[0].new_key_ref);
    expect((await keys.tenantSigner(db.manager, TENANT, done)).publicKeyBytes()).toEqual(Buffer.from(first.new_public_key, 'base64'));
  });

  it('refuses a bad lead time, and a provider that cannot rotate', async () => {
    const { rotations, db, audit, config } = setup();
    await expect(rotations.start(db.manager, TENANT, 'u', { not_before_in_seconds: 5 })).rejects.toMatchObject({ status: 400 });
    await expect(rotations.start(db.manager, TENANT, 'u', { not_before_in_seconds: 'soon' })).rejects.toMatchObject({ status: 400 });
    const plain = new CommandKeyService(config, { name: 'hsm', signerFor: async () => { throw new CommandKeyUnavailableError('x'); } });
    await expect(new AgentKeyRotationService(plain, audit as any, config).start(db.manager, TENANT, 'u')).rejects.toMatchObject({ status: 501 });
    expect(db.rotations).toHaveLength(0);
  });

  it('fails closed when a rotation key no longer matches its recorded hash, or the provider cannot load rotated keys', async () => {
    const { keys, rotations, db, config, provider } = setup();
    const r = await rotations.start(db.manager, TENANT, 'u');
    const during = new Date(new Date(r.not_before).getTime() + 1000);
    // The recorded hash no longer matches what the provider loads for the new ref.
    db.rotations[0].new_key_sha256 = 'f'.repeat(64);
    await rotations.recordReported(db.manager, TENANT, DEV_NEW, 'f'.repeat(64));
    await expect(keys.signerForDevice(db.manager, TENANT, DEV_NEW, during)).rejects.toBeInstanceOf(CommandKeyUnavailableError);
    await expect(keys.tenantSigner(db.manager, TENANT, during)).rejects.toBeInstanceOf(CommandKeyUnavailableError);
    db.rotations[0].new_key_sha256 = r.new_key_sha256;
    await rotations.recordReported(db.manager, TENANT, DEV_NEW, r.new_key_sha256);
    const plain = new CommandKeyService(config, { name: 'hsm', signerFor: (t) => provider.signerFor(t) });
    await expect(plain.signerForDevice(db.manager, TENANT, DEV_NEW, during)).rejects.toThrow(/cannot load rotated keys/);
    await expect(plain.tenantSigner(db.manager, TENANT, during)).rejects.toBeInstanceOf(CommandKeyUnavailableError);
  });

  it('file provider: rotated keys are tenant-bound, never overwritten, and refused in production', async () => {
    const { provider, config } = setup();
    const ref = await provider.createRotationKey(TENANT);
    expect(ref).toMatch(new RegExp(`^file:${TENANT}/[0-9a-f-]{36}$`));
    await expect(provider.signerForRef('22222222-2222-4222-8222-222222222222', ref)).rejects.toBeInstanceOf(CommandKeyUnavailableError);
    await expect(provider.signerForRef(TENANT, `file:${TENANT}/../../etc`)).rejects.toBeInstanceOf(CommandKeyUnavailableError);
    expect(existsSync(join(config.commandKey.rotationDir, TENANT, `${ref.split('/')[1]}.pem`))).toBe(true);
    const prod = new FileCommandKeyProvider({ file: config.commandKey.file, production: true, rotationDir: config.commandKey.rotationDir });
    await expect(prod.signerForRef(TENANT, ref)).rejects.toBeInstanceOf(CommandKeyUnavailableError);
    await expect(prod.createRotationKey(TENANT)).rejects.toBeInstanceOf(CommandKeyUnavailableError);
  });

  it('policy: delivered with the device\'s key, re-signed only when the stored signature is by another key', async () => {
    const { keys, rotations, db, audit, provider } = setup();
    const policies = new AgentPolicyService(keys, audit as any);
    const oldKey = (await provider.signerFor(TENANT)).publicKeyBytes();
    const sections = { posture: '{"interval":60}' };
    const tbs = policySigningBytes('3', { posture: Buffer.from(sections.posture) });
    const stored = (await keys.tenantSigner(db.manager, TENANT)).sign(tbs);
    const policy: any = { version: '3', sections, signature: (await stored).toString('base64') };
    const r = await rotations.start(db.manager, TENANT, 'u');
    const newKey = Buffer.from(r.new_public_key, 'base64');
    await rotations.recordReported(db.manager, TENANT, DEV_OLD, commandKeySha256(oldKey));
    await rotations.recordReported(db.manager, TENANT, DEV_NEW, r.new_key_sha256);
    const during = new Date(new Date(r.not_before).getTime() + 1000);

    const forOld = await policies.toWireForDevice(db.manager, policy, TENANT, DEV_OLD, during);
    expect(forOld.signature).toBe(policy.signature);
    const forNew = await policies.toWireForDevice(db.manager, policy, TENANT, DEV_NEW, during);
    expect(forNew.signature).not.toBe(policy.signature);
    expect(verifyCommandSignature(newKey, tbs, Buffer.from(forNew.signature, 'base64'))).toBe(true);
    // Cached: the same signature on the next delivery.
    expect((await policies.toWireForDevice(db.manager, policy, TENANT, DEV_NEW, during)).signature).toBe(forNew.signature);
    // Nothing for a device that must re-enrol.
    await rotations.sweepTenant(db.manager, TENANT, new Date(new Date(r.grace_ends_at).getTime() + 1));
    await expect(policies.toWireForDevice(db.manager, policy, TENANT, DEV_OLD, new Date(new Date(r.grace_ends_at).getTime() + 1)))
      .rejects.toBeInstanceOf(DeviceKeyRefusedError);
  });
});

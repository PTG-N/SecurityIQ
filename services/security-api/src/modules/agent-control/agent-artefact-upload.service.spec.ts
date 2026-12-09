import { createHash, randomUUID } from 'crypto';
import { existsSync, mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { PassThrough } from 'stream';
import { AgentArtefactUploadService } from './agent-artefact-upload.service';
import { AgentControlAdminController } from './agent-control-admin.controller';
import { AgentControlController } from './agent-control.controller';
import { loadAgentControlConfig } from './agent-control.config';
import { FilesystemArtefactUploadStore } from './artifacts/artefact-upload-store';
import { ARTEFACT_BUNDLE_FORMAT } from './wire/artefact-upload';
import * as SQL from './wire/artefact-upload-sql';

const TENANT = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const DEV = 'DEV-0123456789ABCDEF';
const CMD = '11111111-1111-4111-8111-111111111111';
const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');

/**
 * A fake EntityManager answering the service's SQL (wire/artefact-upload-sql.ts)
 * in the shapes the TypeORM postgres driver returns: plain rows for SELECT
 * and INSERT … RETURNING, [rows, count] for UPDATE … RETURNING.
 */
function fakeDb() {
  const commands = new Map<string, any>();
  const uploads = new Map<string, any>();
  const calls: string[] = [];
  let failCommit = false;
  const manager = {
    async query(sql: string, p: any[] = []) {
      calls.push(sql);
      if (/set_config/.test(sql)) return [];
      if (p[0] !== TENANT) throw new Error('every statement filters on the tenant');
      switch (sql) {
        case SQL.UPLOAD_COMMAND_SQL: return commands.has(p[1]) ? [commands.get(p[1])] : [];
        case SQL.UPLOAD_FOR_COMMAND_SQL: case SQL.LOCK_UPLOAD_FOR_COMMAND_SQL: return uploads.has(p[1]) ? [{ ...uploads.get(p[1]) }] : [];
        case SQL.CLAIM_UPLOAD_SQL: {
          if (uploads.has(p[2])) return [];
          const row = { id: randomUUID(), tenant_id: TENANT, device_id: p[1], command_id: p[2], sha256: p[3], size: String(p[4]), chunks: p[5],
            state: 'receiving', artefact_id: null, format: null, storage_key: null, stored_at: null, expires_at: null, created_at: new Date() };
          uploads.set(p[2], row);
          return [{ ...row }];
        }
        case SQL.COMPLETE_UPLOAD_SQL: {
          const row = [...uploads.values()].find((r) => r.id === p[1] && r.state === 'receiving');
          if (!row) return [[], 0];
          const now = new Date();
          Object.assign(row, { state: 'complete', artefact_id: p[2], format: p[3], storage_key: p[4], stored_at: now, expires_at: new Date(now.getTime() + p[5] * 86_400_000) });
          return [[{ artefact_id: p[2], stored_at: row.stored_at, expires_at: row.expires_at }], 1];
        }
        case SQL.REJECT_UPLOAD_SQL: {
          const row = [...uploads.values()].find((r) => r.id === p[1] && r.state === 'receiving');
          if (row) Object.assign(row, { state: 'rejected', detail: p[2] });
          return [row ? [{ id: row.id }] : [], row ? 1 : 0];
        }
        case SQL.SWEEP_INCOMPLETE_SQL: {
          const due = [...uploads.values()].filter((r) => ['receiving', 'rejected'].includes(r.state) && !r.deleted_at
            && r.created_at.getTime() <= Date.now() - p[1] * 3_600_000);
          for (const r of due) Object.assign(r, { state: r.state === 'receiving' ? 'abandoned' : r.state, deleted_at: new Date() });
          return [due.map((r) => ({ id: r.id, command_id: r.command_id, device_id: r.device_id, state: r.state })), due.length];
        }
        case SQL.SWEEP_EXPIRED_SQL: {
          const due = [...uploads.values()].filter((r) => r.state === 'complete' && r.expires_at <= new Date());
          for (const r of due) Object.assign(r, { state: 'expired', deleted_at: new Date() });
          return [due.map((r) => ({ id: r.id, command_id: r.command_id, device_id: r.device_id, artefact_id: r.artefact_id, storage_key: r.storage_key })), due.length];
        }
        case SQL.DOWNLOADABLE_ARTEFACT_SQL:
          return [...uploads.values()].filter((r) => r.artefact_id === p[1] && r.state === 'complete' && r.expires_at > new Date()).map((r) => ({ ...r }));
        default: throw new Error(`unexpected SQL ${sql.slice(0, 60)}`);
      }
    },
  };
  const ds = {
    async transaction(fn: (m: typeof manager) => Promise<unknown>) {
      const snapshot = new Map([...uploads].map(([k, v]) => [k, { ...v }]));
      try {
        const out = await fn(manager);
        if (failCommit) throw new Error('commit failed');
        return out;
      } catch (err) {
        uploads.clear();
        for (const [k, v] of snapshot) uploads.set(k, v);
        throw err;
      }
    },
  };
  return { manager, ds, commands, uploads, calls, setFailCommit: (v: boolean) => { failCommit = v; } };
}

describe('AgentArtefactUploadService', () => {
  let dir: string;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'siq-upsvc-')); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));
  const device = { tenantId: TENANT, deviceId: DEV, platform: 'linux' };
  const bundle = Buffer.from('a small collected bundle');
  const hdr = { 'x-securityiq-upload-total-size': String(bundle.length), 'x-securityiq-upload-sha256': sha(bundle), 'x-securityiq-chunk-sha256': sha(bundle) };

  function build(env: Record<string, string> = {}, limits?: { artefactUploadMaxBytes: number; artefactRetentionDays: number }) {
    const db = fakeDb();
    db.commands.set(CMD, { id: CMD, device_id: DEV, type: 'COLLECT_ARTEFACT', status: 'accepted', issued_at: new Date(),
      expires_at: new Date(Date.now() + 300_000), final_deadline_at: new Date(Date.now() + 7_200_000), result: null, response_action_id: null });
    const config = loadAgentControlConfig({ AGENT_ARTEFACT_UPLOAD_DIR: dir, ...env });
    const store = new FilesystemArtefactUploadStore(config.artefactUploadDir);
    const audit = { append: jest.fn(async () => ({})) };
    const settings = limits ? { limits: jest.fn(async () => ({ softwarePackageMaxBytes: 1, ...limits })) } : undefined;
    const service = new AgentArtefactUploadService(db.ds as any, config, store, audit as any, settings as any);
    return { db, store, audit, service, config, settings };
  }

  it('config: 200 MiB cap, 30-day retention, upload dir; the cap is a server-wide value', () => {
    const c = loadAgentControlConfig({});
    expect(c.artefactUploadMaxBytes).toBe(200 * 1024 * 1024);
    expect(c.artefactRetentionDays).toBe(30);
    expect(c.artefactUploadDir).toBe('');
    expect(loadAgentControlConfig({ AGENT_ARTEFACT_UPLOAD_MAX_BYTES: '1048576' }).artefactUploadMaxBytes).toBe(1048576);
    expect(() => loadAgentControlConfig({ AGENT_ARTEFACT_RETENTION_DAYS: '0' })).toThrow();
  });

  it('runs the SQL repository in the tenant transaction: chunk, status, complete, complete again', async () => {
    const { service, db, audit } = build();
    await expect(service.chunk(device, CMD, '0', hdr, bundle)).resolves.toEqual({ received: 0, next: 1 });
    await expect(service.status(device, CMD)).resolves.toEqual({ next: 1, size: bundle.length, sha256: sha(bundle), complete: false });
    const body = { chunks: 1, size: bundle.length, sha256: sha(bundle), format: ARTEFACT_BUNDLE_FORMAT };
    const { artefact_ref } = await service.complete(device, CMD, body);
    expect(db.uploads.get(CMD)).toMatchObject({ state: 'complete', artefact_id: artefact_ref, storage_key: `fs:${TENANT}/${artefact_ref}` });
    expect(audit.append).toHaveBeenCalledWith(db.manager, expect.objectContaining({
      tenantId: TENANT, actor: `device:${DEV}`, action: 'agent.artefact_uploaded', targetId: artefact_ref }));
    await expect(service.complete(device, CMD, body)).resolves.toEqual({ artefact_ref });
    await expect(service.status(device, CMD)).resolves.toMatchObject({ complete: true, next: 1 });
    expect(existsSync(join(dir, TENANT, 'incoming', CMD))).toBe(false);
  });

  it('refusals become HTTP errors with the status; a recorded rejection is committed', async () => {
    const { service, db } = build();
    await expect(service.chunk(device, CMD, '0', { ...hdr, 'x-securityiq-chunk-sha256': sha(Buffer.from('x')) }, bundle)).rejects.toMatchObject({ status: 400 });
    await expect(service.status(device, CMD)).rejects.toMatchObject({ status: 404 });
    await service.chunk(device, CMD, '0', hdr, bundle);
    db.commands.get(CMD).status = 'succeeded';
    db.commands.get(CMD).result = { output: { sha256: 'ef'.repeat(32) } };
    await expect(service.complete(device, CMD, { chunks: 1, size: bundle.length, sha256: sha(bundle), format: ARTEFACT_BUNDLE_FORMAT }))
      .rejects.toMatchObject({ status: 409 });
    expect(db.uploads.get(CMD).state).toBe('rejected');
    expect(existsSync(join(dir, TENANT, 'incoming', CMD))).toBe(false);
  });

  it('a failed commit rolls back and deletes the assembled bundle; the chunks stay for a retry', async () => {
    const { service, db } = build();
    await service.chunk(device, CMD, '0', hdr, bundle);
    db.setFailCommit(true);
    await expect(service.complete(device, CMD, { chunks: 1, size: bundle.length, sha256: sha(bundle), format: ARTEFACT_BUNDLE_FORMAT }))
      .rejects.toThrow(/commit failed/);
    expect(db.uploads.get(CMD).state).toBe('receiving');
    expect(existsSync(join(dir, TENANT, 'bundles'))).toBe(true);
    const { readdirSync } = require('fs');
    expect(readdirSync(join(dir, TENANT, 'bundles'))).toEqual([]);
    expect(existsSync(join(dir, TENANT, 'incoming', CMD, '0.chunk'))).toBe(true);
    db.setFailCommit(false);
    await expect(service.complete(device, CMD, { chunks: 1, size: bundle.length, sha256: sha(bundle), format: ARTEFACT_BUNDLE_FORMAT }))
      .resolves.toMatchObject({ artefact_ref: expect.stringMatching(/^[0-9a-f-]{36}$/) });
  });

  it('sweep: incomplete after 24 h loses its chunks (abandoned), expired bundles are deleted; both audited', async () => {
    const { service, db, audit } = build();
    await service.chunk(device, CMD, '0', hdr, bundle);
    await service.sweepTenant(db.manager as any, TENANT);
    expect(db.uploads.get(CMD).state).toBe('receiving'); // not 24 h yet
    db.uploads.get(CMD).created_at = new Date(Date.now() - 25 * 3_600_000);
    await expect(service.sweepTenant(db.manager as any, TENANT)).resolves.toEqual({ abandoned: 1, expired: 0 });
    expect(db.uploads.get(CMD)).toMatchObject({ state: 'abandoned' });
    expect(existsSync(join(dir, TENANT, 'incoming', CMD))).toBe(false);
    expect(audit.append).toHaveBeenCalledWith(db.manager, expect.objectContaining({ action: 'agent.artefact_upload_deleted' }));

    const CMD2 = '22222222-2222-4222-8222-222222222222';
    db.commands.set(CMD2, { ...db.commands.get(CMD), id: CMD2 });
    await service.chunk(device, CMD2, '0', hdr, bundle);
    const { artefact_ref } = await service.complete(device, CMD2, { chunks: 1, size: bundle.length, sha256: sha(bundle), format: ARTEFACT_BUNDLE_FORMAT });
    expect(existsSync(join(dir, TENANT, 'bundles', `${artefact_ref}.bundle`))).toBe(true);
    db.uploads.get(CMD2).expires_at = new Date(Date.now() - 1000);
    await expect(service.sweepTenant(db.manager as any, TENANT)).resolves.toEqual({ abandoned: 0, expired: 1 });
    expect(db.uploads.get(CMD2).state).toBe('expired');
    expect(existsSync(join(dir, TENANT, 'bundles', `${artefact_ref}.bundle`))).toBe(false);
    expect(audit.append).toHaveBeenCalledWith(db.manager, expect.objectContaining({ action: 'agent.artefact_deleted', targetId: artefact_ref }));
  });

  it('admin download: response:execute route streams the bundle with its SHA-256, audited, tenant-scoped', async () => {
    const { service, db, audit, store, config } = build();
    await service.chunk(device, CMD, '0', hdr, bundle);
    const { artefact_ref } = await service.complete(device, CMD, { chunks: 1, size: bundle.length, sha256: sha(bundle), format: ARTEFACT_BUNDLE_FORMAT });
    const ctx = { manager: db.manager };
    const controller = new AgentControlAdminController(ctx as any, {} as any, {} as any, {} as any, {} as any, audit as any, config, service);
    const res: any = Object.assign(new PassThrough(), { headers: {} as Record<string, string>, setHeader(k: string, v: string) { this.headers[k] = v; } });
    const parts: Buffer[] = [];
    res.on('data', (c: Buffer) => parts.push(c));
    const ended = new Promise((r) => res.on('end', r));
    await controller.downloadArtefact({ tenantId: TENANT, userId: 'analyst' } as any, artefact_ref, res);
    await ended;
    expect(Buffer.concat(parts).equals(bundle)).toBe(true);
    expect(res.statusCode).toBe(200);
    expect(res.headers).toMatchObject({ 'Content-Length': String(bundle.length), 'X-SecurityIQ-Artefact-Sha256': sha(bundle) });
    expect(audit.append).toHaveBeenCalledWith(db.manager, expect.objectContaining({
      tenantId: TENANT, actor: 'analyst', action: 'agent.artefact_downloaded', targetId: artefact_ref }));
    // Unknown, other tenant (the query filters on tenant: the fake throws), expired: 404 / refused.
    await expect(controller.downloadArtefact({ tenantId: TENANT, userId: 'a' } as any, randomUUID(), res)).rejects.toMatchObject({ status: 404 });
    await expect(controller.downloadArtefact({ tenantId: TENANT, userId: 'a' } as any, '../x', res)).rejects.toMatchObject({ status: 404 });
    await expect(service.openForDownload(db.manager as any, 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'a', artefact_ref)).rejects.toThrow(/tenant/);
    expect(await store.openBundle('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', `fs:${TENANT}/${artefact_ref}`)).toBeNull();
    db.uploads.get(CMD).expires_at = new Date(Date.now() - 1);
    await expect(controller.downloadArtefact({ tenantId: TENANT, userId: 'a' } as any, artefact_ref, res)).rejects.toMatchObject({ status: 404 });
  });

  it('the chunk route takes application/octet-stream only (415) and hands the raw bytes to the service', async () => {
    const chunk = jest.fn(async () => ({ received: 0, next: 1 }));
    const controller = new AgentControlController({} as any, {} as any, {} as any, {} as any, {} as any, {} as any, { chunk } as any);
    const raw = Buffer.from('bytes');
    expect(() => controller.uploadChunk(device, CMD, '0', { headers: { 'content-type': 'application/json' }, rawBody: raw })).toThrow();
    await expect(controller.uploadChunk(device, CMD, '0', { headers: { 'content-type': 'application/octet-stream' }, rawBody: raw }))
      .resolves.toEqual({ received: 0, next: 1 });
    expect(chunk).toHaveBeenCalledWith(device, CMD, '0', { 'content-type': 'application/octet-stream' }, raw);
  });

  // ── Per-tenant limits (round 7) ─────────────────────────────────────────

  it('the tenant\'s lower upload cap applies to chunks (413) and its retention to complete', async () => {
    const { service, db, settings } = build({}, { artefactUploadMaxBytes: bundle.length - 1, artefactRetentionDays: 3 });
    await expect(service.chunk(device, CMD, '0', hdr, bundle)).rejects.toMatchObject({ status: 413 });
    expect(settings!.limits).toHaveBeenCalledWith(db.manager, TENANT);
    const ok = build({}, { artefactUploadMaxBytes: 1024, artefactRetentionDays: 3 });
    await ok.service.chunk(device, CMD, '0', hdr, bundle);
    await ok.service.complete(device, CMD, { chunks: 1, size: bundle.length, sha256: sha(bundle), format: ARTEFACT_BUNDLE_FORMAT });
    const row = ok.db.uploads.get(CMD);
    expect(Math.round((row.expires_at.getTime() - row.stored_at.getTime()) / 86_400_000)).toBe(3);
  });

  it('a cap lowered between the chunks and complete rejects the upload instead of failing in storage', async () => {
    const limits = { artefactUploadMaxBytes: 1024, artefactRetentionDays: 30 };
    const { service, db } = build({}, limits);
    await service.chunk(device, CMD, '0', hdr, bundle);
    limits.artefactUploadMaxBytes = 4;
    await expect(service.complete(device, CMD, { chunks: 1, size: bundle.length, sha256: sha(bundle), format: ARTEFACT_BUNDLE_FORMAT }))
      .rejects.toMatchObject({ status: 409 });
    expect(db.uploads.get(CMD).state).toBe('rejected');
  });

  it('sweep and download pass the tenant\'s retention in force to the SQL', async () => {
    const { service, db } = build({}, { artefactUploadMaxBytes: 1024, artefactRetentionDays: 2 });
    await service.sweepTenant(db.manager as any, TENANT);
    const sweep = db.calls.indexOf(SQL.SWEEP_EXPIRED_SQL);
    expect(sweep).toBeGreaterThan(-1);
    expect(SQL.SWEEP_EXPIRED_SQL).toMatch(/stored_at <= now\(\) - make_interval\(days => \$2::int\)/);
    expect(SQL.DOWNLOADABLE_ARTEFACT_SQL).toMatch(/stored_at > now\(\) - make_interval\(days => \$3::int\)/);
  });
});

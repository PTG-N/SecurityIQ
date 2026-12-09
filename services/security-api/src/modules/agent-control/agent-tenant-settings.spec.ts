import { AgentControlAdminController } from './agent-control-admin.controller';
import { loadAgentControlConfig } from './agent-control.config';
import { AgentTenantSettingsService } from './agent-tenant-settings.service';
import {
  LOCK_TENANT_SETTINGS_SQL, TENANT_SETTINGS_SQL, UPSERT_TENANT_SETTINGS_SQL, effectiveLimits, parseSettingsUpdate,
} from './wire/tenant-settings';

const TENANT = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const MiB = 1024 * 1024;
const caps = { artefactUploadMaxBytes: 200 * MiB, softwarePackageMaxBytes: 2 * 1024 ** 3, artefactRetentionDays: 30 };

/** agent_tenant_settings for one tenant, answering the service's SQL. */
function fakeSettingsDb() {
  let row: any = null;
  const calls: Array<{ sql: string; p: any[] }> = [];
  const manager = {
    async query(sql: string, p: any[] = []) {
      calls.push({ sql, p });
      if (p[0] !== TENANT) throw new Error('every statement filters on the tenant');
      if (sql === TENANT_SETTINGS_SQL || sql === LOCK_TENANT_SETTINGS_SQL) return row ? [{ ...row }] : [];
      if (sql === UPSERT_TENANT_SETTINGS_SQL) {
        row = { tenant_id: p[0], max_artefact_upload_bytes: p[1] === null ? null : String(p[1]), max_software_package_bytes: p[2] === null ? null : String(p[2]),
          upload_retention_days: p[3], updated_by: p[4], updated_at: new Date() };
        return [{ ...row }];
      }
      throw new Error(`unexpected SQL ${sql.slice(0, 50)}`);
    },
  };
  return { manager, calls, row: () => row };
}

describe('per-tenant agent limits (agent_tenant_settings)', () => {
  it('effective limits: a tenant value only ever lowers the server cap; null and junk mean the server value', () => {
    expect(effectiveLimits(caps, null)).toEqual(caps);
    expect(effectiveLimits(caps, { maxArtefactUploadBytes: 10 * MiB, maxSoftwarePackageBytes: null, uploadRetentionDays: 7 }))
      .toEqual({ ...caps, artefactUploadMaxBytes: 10 * MiB, artefactRetentionDays: 7 });
    // A value stored before the server cap was lowered cannot raise it.
    expect(effectiveLimits({ ...caps, artefactUploadMaxBytes: 5 * MiB }, { maxArtefactUploadBytes: 10 * MiB, maxSoftwarePackageBytes: null, uploadRetentionDays: null }).artefactUploadMaxBytes)
      .toBe(5 * MiB);
    expect(effectiveLimits(caps, { maxArtefactUploadBytes: 0, maxSoftwarePackageBytes: -1, uploadRetentionDays: NaN })).toEqual(caps);
  });

  it('updates: positive integers up to the cap, null restores, absent keeps; anything else is refused', () => {
    expect(parseSettingsUpdate({ max_artefact_upload_bytes: 50 * MiB }, caps, null))
      .toEqual({ settings: { maxArtefactUploadBytes: 50 * MiB, maxSoftwarePackageBytes: null, uploadRetentionDays: null } });
    const current = { maxArtefactUploadBytes: 50 * MiB, maxSoftwarePackageBytes: 100 * MiB, uploadRetentionDays: 7 };
    expect(parseSettingsUpdate({ upload_retention_days: null }, caps, current))
      .toEqual({ settings: { ...current, uploadRetentionDays: null } });
    for (const bad of [
      { max_artefact_upload_bytes: 300 * MiB }, // raise: refused
      { upload_retention_days: 31 },
      { max_software_package_bytes: 3 * 1024 ** 3 },
      { max_artefact_upload_bytes: 0 }, { max_artefact_upload_bytes: 1.5 }, { max_artefact_upload_bytes: '100' },
      { retention: 3 }, {}, [], null,
    ]) {
      expect('errors' in parseSettingsUpdate(bad, caps, current)).toBe(true);
    }
    expect((parseSettingsUpdate({ upload_retention_days: 31 }, caps, null) as any).errors[0]).toMatch(/may only lower the server limit \(30\)/);
  });

  it('service: read-modify-write under a row lock, audited with before and after, view shows all three layers', async () => {
    const db = fakeSettingsDb();
    const audit = { append: jest.fn(async () => ({})) };
    const svc = new AgentTenantSettingsService(loadAgentControlConfig({}), audit as any);
    expect(await svc.view(db.manager as any, TENANT)).toMatchObject({
      settings: { max_artefact_upload_bytes: null, max_software_package_bytes: null, upload_retention_days: null },
      effective: { max_artefact_upload_bytes: 200 * MiB, upload_retention_days: 30 },
    });
    const v = await svc.update(db.manager as any, TENANT, 'admin-1', { max_artefact_upload_bytes: 20 * MiB, upload_retention_days: 7 });
    expect(v).toMatchObject({
      settings: { max_artefact_upload_bytes: 20 * MiB, upload_retention_days: 7 },
      server_limits: { max_artefact_upload_bytes: 200 * MiB, upload_retention_days: 30 },
      effective: { max_artefact_upload_bytes: 20 * MiB, max_software_package_bytes: 2 * 1024 ** 3, upload_retention_days: 7 },
      updated_by: 'admin-1',
    });
    expect(db.calls[db.calls.length - 1].sql).toBe(UPSERT_TENANT_SETTINGS_SQL);
    expect(db.calls.some((c) => c.sql === LOCK_TENANT_SETTINGS_SQL)).toBe(true);
    expect(audit.append).toHaveBeenCalledWith(db.manager, expect.objectContaining({
      tenantId: TENANT, actor: 'admin-1', action: 'agent.tenant_settings_updated',
      payload: expect.objectContaining({ before: null, after: { maxArtefactUploadBytes: 20 * MiB, maxSoftwarePackageBytes: null, uploadRetentionDays: 7 } }),
    }));
    await expect(svc.limits(db.manager as any, TENANT)).resolves.toEqual({ ...caps, artefactUploadMaxBytes: 20 * MiB, artefactRetentionDays: 7 });
    // A raise is refused with 400 and nothing is written or audited.
    const before = db.row();
    await expect(svc.update(db.manager as any, TENANT, 'admin-1', { upload_retention_days: 90 })).rejects.toMatchObject({ status: 400 });
    expect(db.row()).toEqual(before);
    expect(audit.append).toHaveBeenCalledTimes(1);
  });

  it('admin routes go through the tenant-bound manager', async () => {
    const db = fakeSettingsDb();
    const audit = { append: jest.fn(async () => ({})) };
    const config = loadAgentControlConfig({});
    const svc = new AgentTenantSettingsService(config, audit as any);
    const controller = new AgentControlAdminController({ manager: db.manager } as any, {} as any, {} as any, {} as any, {} as any,
      audit as any, config, undefined, svc);
    const p = { tenantId: TENANT, userId: 'admin-2' } as any;
    await expect(controller.setTenantSettings(p, { max_software_package_bytes: 500 * MiB })).resolves.toMatchObject({
      effective: { max_software_package_bytes: 500 * MiB } });
    await expect(controller.getTenantSettings(p)).resolves.toMatchObject({ settings: { max_software_package_bytes: 500 * MiB } });
    const without = new AgentControlAdminController({ manager: db.manager } as any, {} as any, {} as any, {} as any, {} as any, audit as any, config);
    await expect(without.getTenantSettings(p)).rejects.toMatchObject({ status: 503 });
  });

  it('a software upload by the tenant is capped by its setting (never above the server cap)', async () => {
    const db = fakeSettingsDb();
    const audit = { append: jest.fn(async () => ({})) };
    const config = loadAgentControlConfig({ AGENT_SOFTWARE_PUBLISH_TENANTS: TENANT });
    const svc = new AgentTenantSettingsService(config, audit as any);
    await svc.update(db.manager as any, TENANT, 'admin', { max_software_package_bytes: 3 * MiB });
    const publish = jest.fn(async () => { throw Object.assign(new (require('./artifacts/artifact-files').PublishError)(413, 'too large')); });
    const controller = new AgentControlAdminController({ manager: db.manager } as any, {} as any, {} as any, {} as any,
      { publishSoftwarePackage: publish } as any, audit as any, config, undefined, svc);
    const req = { headers: { 'content-type': 'application/octet-stream', 'content-length': '10' } };
    await expect(controller.uploadSoftwarePackage({ tenantId: TENANT, userId: 'admin' } as any, 'pkg-1', req, 'linux', 'amd64', 'deb', 'P'))
      .rejects.toMatchObject({ status: 413 });
    expect(publish).toHaveBeenCalledWith(expect.objectContaining({ maxBytes: 3 * MiB, declaredLength: 10 }));
  });
});

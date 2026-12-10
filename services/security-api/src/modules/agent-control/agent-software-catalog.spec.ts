import { noRotation } from './keys/testing';
import { createHash } from 'crypto';
import { mkdirSync, mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { PassThrough } from 'stream';
import { AgentControlAdminController } from './agent-control-admin.controller';
import { AgentControlController } from './agent-control.controller';
import { loadAgentControlConfig } from './agent-control.config';
import { AgentSoftwareCatalogService } from './agent-software-catalog.service';
import { FilesystemArtifactStore } from './artifacts/artifact-store';
import { RECORD_SOFTWARE_SQL, SOFTWARE_FOR_PLATFORM_SQL, VISIBLE_SOFTWARE_SQL } from './wire/software-registry-sql';

const T1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const T2 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const sha = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');

/** agent_software_package rows per tenant, answering the registry SQL as RLS would (tenant-bound). */
function registry() {
  const rows: any[] = [];
  const managerFor = (tenant: string) => ({
    query: async (sql: string, p: any[]) => {
      if (p[0] !== tenant) return []; // RLS: another tenant's rows do not exist
      if (sql === RECORD_SOFTWARE_SQL) { rows.push({ tenant: p[0], id: p[1], platform: p[2], arch: p[3], sha256: p[5] }); return [{ id: 'r' }]; }
      if (sql === VISIBLE_SOFTWARE_SQL) return rows.filter((r) => r.tenant === p[0] && r.id === p[1] && r.platform === p[2] && [p[3], 'any'].includes(r.arch)).map((r) => ({ sha256: r.sha256 }));
      if (sql === SOFTWARE_FOR_PLATFORM_SQL) return rows.filter((r) => r.tenant === p[0] && r.id === p[1] && r.platform === p[2]).map(() => ({ x: 1 }));
      if (/set_config/.test(sql)) return [];
      throw new Error(`unexpected SQL ${sql.slice(0, 40)}`);
    },
  });
  let bound = '';
  const ds = { transaction: async (fn: any) => fn({ query: async (sql: string, p: any[]) => {
    if (/set_config/.test(sql)) { bound = p[1]; return []; }
    return managerFor(bound).query(sql, p);
  } }) };
  return { rows, managerFor, catalog: new AgentSoftwareCatalogService(ds as any) };
}

describe('SR-08: software packages are visible only to the tenant that published them', () => {
  const pkg = Buffer.alloc(4096, 0x33);
  let dir: string | undefined;
  const ready = () => dir ??= (() => {
    const d = mkdtempSync(join(tmpdir(), 'siq-sw-'));
    const put = (kind: string, data: Buffer | string) => { mkdirSync(join(d, kind, 'tool'), { recursive: true }); writeFileSync(join(d, kind, 'tool', 'linux-any'), data); };
    put('ARTIFACT_KIND_SOFTWARE_PACKAGE', pkg);
    put('ARTIFACT_KIND_SOFTWARE_MANIFEST', JSON.stringify({ id: 'tool', platform: 'linux', format: 'deb', sha256: sha(pkg), size: pkg.length, product: { name: 'Tool' }, uninstall: {} }));
    return d;
  })();
  const response = () => Object.assign(new PassThrough(), { headers: {} as any, statusCode: 0, setHeader(k: string, v: string) { this.headers[k] = v; },
    removeHeader() { return undefined; }, status(c: number) { this.statusCode = c; return this; } });

  function controller(catalog: AgentSoftwareCatalogService) {
    const config = loadAgentControlConfig({ AGENT_ARTIFACT_DIR: ready() });
    const signer = { signerFor: async () => ({ sign: async () => Buffer.alloc(64) }) };
    return new AgentControlController({} as any, {} as any, {} as any, new FilesystemArtifactStore(config), noRotation(signer) as any,
      { consume: () => undefined } as any, {} as any, config, undefined, undefined, undefined, catalog);
  }
  const device = (tenantId: string) => ({ tenantId, deviceId: 'DEV-0123456789ABCDEF', platform: 'linux' }) as any;

  it('another tenant\'s package and manifest are 404 for this tenant\'s devices; its own are served', async () => {
    const reg = registry();
    await reg.catalog.record(reg.managerFor(T1) as any, T1, 'admin', { manifest: { id: 'tool', platform: 'linux', format: 'deb', sha256: sha(pkg), size: pkg.length, product: { name: 'Tool' }, uninstall: {} } } as any);
    const c = controller(reg.catalog);
    for (const kind of ['ARTIFACT_KIND_SOFTWARE_PACKAGE', 'ARTIFACT_KIND_SOFTWARE_MANIFEST']) {
      await expect(c.artifact(device(T2), kind, 'tool', 'linux', 'amd64', response() as any)).rejects.toMatchObject({ status: 404 });
    }
    const res: any = response();
    res.resume();
    await c.artifact(device(T1), 'ARTIFACT_KIND_SOFTWARE_PACKAGE', 'tool', 'linux', 'amd64', res);
    expect(res.headers['Content-Length']).toBe(String(pkg.length));
    const man: any = response();
    man.end = (b: Buffer) => { man.body = b; };
    await c.artifact(device(T1), 'ARTIFACT_KIND_SOFTWARE_MANIFEST', 'tool', 'linux', 'amd64', man);
    expect(man.statusCode).toBe(200);
  });

  it('a registry row for other bytes (store swapped behind the server) does not make the package visible', async () => {
    const reg = registry();
    await reg.catalog.record(reg.managerFor(T1) as any, T1, 'admin', { manifest: { id: 'tool', platform: 'linux', format: 'deb', sha256: 'ee'.repeat(32), size: 1, product: {}, uninstall: {} } } as any);
    await expect(controller(reg.catalog).artifact(device(T1), 'ARTIFACT_KIND_SOFTWARE_PACKAGE', 'tool', 'linux', 'amd64', response() as any))
      .rejects.toMatchObject({ status: 404 });
  });

  it('the admin upload records the publication in the uploader\'s tenant', async () => {
    const reg = registry();
    const published = { manifest: { id: 'p1', platform: 'windows', arch: 'amd64', format: 'msi', sha256: 'ab'.repeat(32), size: 9, product: { name: 'P' }, uninstall: { msi_product_code: '{12345678-1234-1234-1234-123456789ABC}' } }, manifestBody: Buffer.from('{}'), leaf: 'windows-amd64' };
    const config = loadAgentControlConfig({ AGENT_SOFTWARE_PUBLISH_TENANTS: T1 });
    const audit = { append: jest.fn(async () => ({})) };
    const admin = new AgentControlAdminController({ manager: reg.managerFor(T1) } as any, {} as any, {} as any, {} as any,
      { publishSoftwarePackage: async () => published } as any, audit as any, config, undefined, undefined, reg.catalog);
    await admin.uploadSoftwarePackage({ tenantId: T1, userId: 'admin' } as any, 'p1', { headers: { 'content-type': 'application/octet-stream' } }, 'windows', 'amd64', 'msi', 'P');
    expect(reg.rows).toEqual([{ tenant: T1, id: 'p1', platform: 'windows', arch: 'amd64', sha256: 'ab'.repeat(32) }]);
    expect(await reg.catalog.publishedFor(reg.managerFor(T1) as any, T1, 'p1', 'windows')).toBe(true);
    expect(await reg.catalog.publishedFor(reg.managerFor(T2) as any, T2, 'p1', 'windows')).toBe(false);
  });
});

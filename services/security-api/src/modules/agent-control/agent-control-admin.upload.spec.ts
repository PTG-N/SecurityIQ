import { createHash } from 'crypto';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { Readable } from 'stream';
import { loadAgentControlConfig } from './agent-control.config';
import { AgentControlAdminController } from './agent-control-admin.controller';
import { FilesystemArtifactStore, parseArtifactRef, prepareSoftwarePackage } from './artifacts/artifact-store';

/** POST admin/software-packages/:softwareId — streamed upload, manifest from computed values. */
describe('AgentControlAdminController.uploadSoftwarePackage', () => {
  let dir: string;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'siq-adm-')); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));
  const TENANT = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  const principal = { tenantId: TENANT, userId: 'it-ops' } as any;

  const build = (env: Record<string, string> = {}) => {
    const config = loadAgentControlConfig({ AGENT_ARTIFACT_DIR: dir, AGENT_SOFTWARE_PUBLISH_TENANTS: TENANT, ...env });
    const store = new FilesystemArtifactStore(config);
    const audit = { append: jest.fn(async () => ({})) };
    const ctx = { manager: { tag: 'tenant-manager' } };
    const controller = new AgentControlAdminController(ctx as any, {} as any, {} as any, {} as any, store, audit as any, config);
    return { controller, store, audit, ctx };
  };
  const request = (body: Buffer, headers: Record<string, string> = {}) => Object.assign(Readable.from([body]), {
    headers: { 'content-type': 'application/octet-stream', 'content-length': String(body.length), ...headers },
  });
  const upload = (controller: AgentControlAdminController, req: any, q: Record<string, string | undefined> = {}, p = principal) => {
    const v: Record<string, string | undefined> = { platform: 'linux', arch: 'amd64', format: 'deb', product_name: 'jq', ...q };
    return controller.uploadSoftwarePackage(p, q.id ?? 'jq-1.7', req, v.platform, v.arch, v.format, v.product_name,
      v.product_version, v.product_publisher, v.msi_product_code);
  };

  it('stores the package, returns the generated manifest, audits it, and the package is servable', async () => {
    const { controller, store, audit, ctx } = build();
    const body = Buffer.alloc(2 * 1024 * 1024 + 3, 1);
    // Anything the uploader might add about hash or size is not even a parameter.
    const out = await upload(controller, request(body), { product_version: '1.7' });
    const sha256 = createHash('sha256').update(body).digest('hex');
    expect(out).toMatchObject({ software_id: 'jq-1.7', platform: 'linux', arch: 'amd64', sha256, size: body.length,
      manifest: { id: 'jq-1.7', format: 'deb', sha256, size: body.length, product: { name: 'jq', version: '1.7' } } });
    expect(audit.append).toHaveBeenCalledWith(ctx.manager, expect.objectContaining({
      tenantId: TENANT, actor: 'it-ops', action: 'agent.software_package.published', targetId: 'jq-1.7/linux-amd64',
    }));
    const p = await prepareSoftwarePackage(store, parseArtifactRef('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'jq-1.7', 'linux', 'amd64')!);
    expect('opened' in p).toBe(true);
    if ('opened' in p) p.opened.stream.destroy();
  });

  it('fails closed: uploads are refused unless the tenant is listed in AGENT_SOFTWARE_PUBLISH_TENANTS', async () => {
    const { controller } = build({ AGENT_SOFTWARE_PUBLISH_TENANTS: '' });
    await expect(upload(controller, request(Buffer.from('x')))).rejects.toMatchObject({ status: 403 });
    const other = build();
    await expect(upload(other.controller, request(Buffer.from('x')), {}, { ...principal, tenantId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb' }))
      .rejects.toMatchObject({ status: 403 });
  });

  it('maps refusals to HTTP: non-octet-stream 400, over the cap 413, duplicate 409, bad metadata 400', async () => {
    const { controller } = build({ AGENT_SOFTWARE_PACKAGE_MAX_BYTES: String(1024 * 1024) });
    await expect(upload(controller, request(Buffer.from('{}'), { 'content-type': 'application/json' }))).rejects.toMatchObject({ status: 400 });
    await expect(upload(controller, request(Buffer.alloc(1024 * 1024 + 1)))).rejects.toMatchObject({ status: 413 });
    await upload(controller, request(Buffer.from('package')));
    await expect(upload(controller, request(Buffer.from('package 2')))).rejects.toMatchObject({ status: 409 });
    await expect(upload(controller, request(Buffer.from('m')), { id: 'tool', platform: 'windows', format: 'msi' }))
      .rejects.toMatchObject({ status: 400, message: expect.stringMatching(/msi_product_code/) });
    await expect(upload(controller, request(Buffer.from('x'), { 'content-length': 'abc' }))).rejects.toMatchObject({ status: 400 });
  });
});

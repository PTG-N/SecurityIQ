import { noRotation } from './keys/testing';
import { createHash, generateKeyPairSync } from 'crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'fs';
import { createServer, get as httpGet } from 'http';
import type { AddressInfo } from 'net';
import { tmpdir } from 'os';
import { join } from 'path';
import { loadAgentControlConfig } from './agent-control.config';
import { AgentControlController } from './agent-control.controller';
import { FilesystemArtifactStore } from './artifacts/artifact-store';
import { manifestSigningBytes } from './wire/software-manifest';
import { artifactSigningBytes } from './wire/canonical';
import { rawPublicKey, signEd25519, verifyEd25519 } from './wire/ed25519';

/**
 * The artefact endpoint over a real HTTP response: software packages are
 * streamed with Content-Length and no signature (and no command-key call);
 * manifests and every other kind are signed exactly as before.
 */
describe('AgentControlController.artifact', () => {
  let dir: string;
  let server: ReturnType<typeof createServer>;
  let base: string;
  const device = { tenantId: 'T1', deviceId: 'DEV-0123456789ABCDEF' } as any;
  const key = generateKeyPairSync('ed25519').privateKey;
  const pub = rawPublicKey(key);
  const pkg = Buffer.alloc(3 * 1024 * 1024 + 17, 0x5a);
  const manifest = Buffer.from(JSON.stringify({ id: 'tool', platform: 'linux', format: 'deb',
    sha256: createHash('sha256').update(pkg).digest('hex'), size: pkg.length, product: { name: 'Tool' }, uninstall: {} }));
  const signerFor = jest.fn(async () => ({ sign: async (b: Buffer) => signEd25519(key, b) }));

  let started: Promise<void> | undefined;
  const ready = () => (started ??= start());
  async function start() {
    dir = mkdtempSync(join(tmpdir(), 'siq-ctl-'));
    const put = (kind: string, v: string, leaf: string, data: Buffer | string) => {
      mkdirSync(join(dir, kind, v), { recursive: true });
      writeFileSync(join(dir, kind, v, leaf), data);
    };
    put('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'tool', 'linux-any', pkg);
    put('ARTIFACT_KIND_SOFTWARE_MANIFEST', 'tool', 'linux-any', manifest);
    put('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'tampered', 'linux-any', Buffer.from('x'.repeat(10)));
    put('ARTIFACT_KIND_SOFTWARE_MANIFEST', 'tampered', 'linux-any', JSON.stringify({ id: 'tampered', platform: 'linux', format: 'deb',
      sha256: createHash('sha256').update('y'.repeat(10)).digest('hex'), size: 10, product: { name: 'T' }, uninstall: {} }));
    put('ARTIFACT_KIND_RULE_BUNDLE', '2', 'any-any', '{"rules":[]}');
    put('ARTIFACT_KIND_YARA_SET', '5', 'any-any', 'rule r { condition: true }');
    const store = new FilesystemArtifactStore(loadAgentControlConfig({ AGENT_ARTIFACT_DIR: dir }));
    const controller = new AgentControlController(
      {} as any, {} as any, {} as any, store, noRotation({ signerFor }) as any, { consume: () => undefined } as any, {} as any,
    );
    server = createServer(async (req, res: any) => {
      res.status = (c: number) => { res.statusCode = c; return res; };
      const u = new URL(req.url!, 'http://x');
      const [, kind, version] = u.pathname.split('/');
      try {
        await controller.artifact(device, kind, version, u.searchParams.get('platform') ?? '', u.searchParams.get('arch') ?? '', res);
      } catch (err: any) {
        res.statusCode = err?.status ?? 500;
        res.end(String(err?.message));
      }
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    server.unref();
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  }
  afterAll(() => { server?.close(); rmSync(dir, { recursive: true, force: true }); });

  const fetch = async (path: string) => { await ready(); return get(path); };
  const get = (path: string) => new Promise<{ status: number; headers: any; body: Buffer }>((resolve, reject) => {
    httpGet(`${base}${path}`, (res) => {
      const c: Buffer[] = [];
      res.on('data', (d: Buffer) => c.push(d));
      res.on('end', () => resolve({ status: res.statusCode!, headers: res.headers, body: Buffer.concat(c) }));
    }).on('error', reject);
  });

  it('streams a software package with Content-Length and no signature, without touching the command key', async () => {
    signerFor.mock.calls.length = 0;
    const r = await fetch('/ARTIFACT_KIND_SOFTWARE_PACKAGE/tool?platform=linux&arch=amd64');
    expect(r.status).toBe(200);
    expect(r.headers['content-length']).toBe(String(pkg.length));
    expect(r.headers['x-securityiq-artifact-signature']).toBeUndefined();
    expect(r.body.equals(pkg)).toBe(true);
    expect(signerFor).toHaveBeenCalledTimes(0);
  });

  it('answers 404 for a package that does not match its manifest, or for another platform', async () => {
    expect((await fetch('/ARTIFACT_KIND_SOFTWARE_PACKAGE/tampered?platform=linux&arch=amd64')).status).toBe(404);
    expect((await fetch('/ARTIFACT_KIND_SOFTWARE_PACKAGE/tool?platform=windows&arch=amd64')).status).toBe(404);
  });

  it('still signs the manifest over its domain-separated signing bytes', async () => {
    const r = await fetch('/ARTIFACT_KIND_SOFTWARE_MANIFEST/tool?platform=linux&arch=amd64');
    expect(r.status).toBe(200);
    expect(r.body.equals(manifest)).toBe(true);
    const sig = Buffer.from(r.headers['x-securityiq-artifact-signature'], 'base64');
    expect(verifyEd25519(pub, manifestSigningBytes(manifest), sig)).toBe(true);
    expect(verifyEd25519(pub, manifest, sig)).toBe(false);
  });

  it.each([
    ['ARTIFACT_KIND_RULE_BUNDLE', '2', '{"rules":[]}'],
    ['ARTIFACT_KIND_YARA_SET', '5', 'rule r { condition: true }'],
  ])('signs %s over the SR-07 artefact signing bytes, not raw', async (kind, version, body) => {
    const r = await fetch(`/${kind}/${version}?platform=linux&arch=amd64`);
    expect(r.status).toBe(200);
    expect(r.body.toString()).toBe(body);
    const sig = Buffer.from(r.headers['x-securityiq-artifact-signature'], 'base64');
    const bound = artifactSigningBytes({ kind, version, platform: 'linux', arch: 'amd64', body: Buffer.from(body) });
    expect(verifyEd25519(pub, bound, sig)).toBe(true);
    expect(verifyEd25519(pub, Buffer.from(body), sig)).toBe(false);
    // Bound to the request: not valid for another version, platform or kind.
    expect(verifyEd25519(pub, artifactSigningBytes({ kind, version: '1', platform: 'linux', arch: 'amd64', body: Buffer.from(body) }), sig)).toBe(false);
    expect(verifyEd25519(pub, artifactSigningBytes({ kind, version, platform: 'windows', arch: 'amd64', body: Buffer.from(body) }), sig)).toBe(false);
    expect(verifyEd25519(pub, artifactSigningBytes({ kind: 'ARTIFACT_KIND_QUERY_CATALOGUE', version, platform: 'linux', arch: 'amd64', body: Buffer.from(body) }), sig)).toBe(false);
  });
});

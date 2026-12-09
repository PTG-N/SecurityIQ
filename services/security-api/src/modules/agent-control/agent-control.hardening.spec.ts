import { createHash } from 'crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { PassThrough } from 'stream';
import { loadAgentControlConfig } from './agent-control.config';
import { AgentControlController } from './agent-control.controller';
import { AgentRateLimitService } from './agent-rate-limit.service';
import { FilesystemArtifactStore } from './artifacts/artifact-store';
import { clientAddress } from './wire/request-auth';
import { AuditThrottle } from './wire/audit-throttle';

const TENANT = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

/**
 * Round 7 hardening of the agent-facing routes: per-client-address enrolment
 * limits behind the proxy, the tenant's software package cap on downloads,
 * audit of package downloads, throttled audit of refusals.
 */
describe('agent-facing route hardening', () => {
  it('clientAddress: the socket peer unless it is a trusted proxy; then the right-most untrusted X-Forwarded-For hop', () => {
    expect(clientAddress('::ffff:203.0.113.7', '1.2.3.4', [])).toBe('203.0.113.7'); // untrusted peer: header ignored
    expect(clientAddress('10.0.0.5', '198.51.100.1, 192.0.2.9', ['10.0.0.5'])).toBe('192.0.2.9');
    expect(clientAddress('10.0.0.5', '192.0.2.9, 10.0.0.6', ['10.0.0.5', '10.0.0.6'])).toBe('192.0.2.9');
    expect(clientAddress('10.0.0.5', 'not-an-ip', ['10.0.0.5'])).toBe('10.0.0.5');
    expect(clientAddress('10.0.0.5', undefined, ['10.0.0.5'])).toBe('10.0.0.5');
    expect(clientAddress(undefined, undefined, [])).toBe('unknown');
  });

  it('enrol is limited per client, not per proxy: two clients behind the proxy have separate buckets', async () => {
    const config = loadAgentControlConfig({ AGENT_TRUSTED_PROXY_ADDRESSES: '10.0.0.5', AGENT_RATE_ENROL_BURST: '1', AGENT_RATE_ENROL_PER_SEC: '0.001' });
    const enrol = jest.fn(async () => ({ accepted: true }));
    const controller = new AgentControlController({ enrol } as any, {} as any, {} as any, {} as any, {} as any,
      new AgentRateLimitService(config), {} as any, config);
    const req = (xff: string) => ({ socket: { remoteAddress: '10.0.0.5' }, headers: { 'x-forwarded-for': xff }, method: 'POST', originalUrl: '/x' });
    const res = { setHeader: () => undefined } as any;
    await expect(controller.enrol({}, req('192.0.2.1'), res)).resolves.toBeDefined();
    await expect(controller.enrol({}, req('192.0.2.2'), res)).resolves.toBeDefined();
    expect(() => controller.enrol({}, req('192.0.2.1'), res)).toThrow();
  });

  describe('software package downloads', () => {
    let dir: string | undefined;
    const pkg = Buffer.alloc(64 * 1024, 0x42);
    // Lazy (the stand-in runner has no beforeAll); removed in afterAll under Jest.
    const ready = (): string => dir ??= setup();
    function setup(): string {
      const d = mkdtempSync(join(tmpdir(), 'siq-hard-'));
      const put = (kind: string, leaf: string, data: Buffer | string) => {
        mkdirSync(join(d, kind, 'tool'), { recursive: true });
        writeFileSync(join(d, kind, 'tool', leaf), data);
      };
      put('ARTIFACT_KIND_SOFTWARE_PACKAGE', 'linux-any', pkg);
      put('ARTIFACT_KIND_SOFTWARE_MANIFEST', 'linux-any', JSON.stringify({ id: 'tool', platform: 'linux', format: 'deb',
        sha256: createHash('sha256').update(pkg).digest('hex'), size: pkg.length, product: { name: 'Tool' }, uninstall: {} }));
      return d;
    }
    afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

    function controllerWith(cap: number, records: any[]) {
      const config = loadAgentControlConfig({ AGENT_ARTIFACT_DIR: ready() });
      const settings = { limitsForTenant: async () => ({ artefactUploadMaxBytes: 1, artefactRetentionDays: 1, softwarePackageMaxBytes: cap }) };
      const agentAudit = { record: async (t: string, e: any) => { records.push({ t, e }); } };
      return new AgentControlController({} as any, {} as any, {} as any, new FilesystemArtifactStore(config), {} as any,
        { consume: () => undefined } as any, {} as any, config, settings as any, agentAudit as any);
    }
    const device = { tenantId: TENANT, deviceId: 'DEV-0123456789ABCDEF', platform: 'linux' };
    const response = () => Object.assign(new PassThrough(), { headers: {} as any, setHeader(k: string, v: string) { this.headers[k] = v; },
      removeHeader() { return undefined; } });

    it('is audited in the device tenant before the first byte', async () => {
      const records: any[] = [];
      const res: any = response();
      const parts: Buffer[] = [];
      res.on('data', (c: Buffer) => parts.push(c));
      await controllerWith(1024 * 1024, records).artifact(device as any, 'ARTIFACT_KIND_SOFTWARE_PACKAGE', 'tool', 'linux', 'amd64', res);
      expect(Buffer.concat(parts).equals(pkg)).toBe(true);
      expect(records).toEqual([{ t: TENANT, e: expect.objectContaining({
        action: 'agent.software_package_downloaded', actor: 'device:DEV-0123456789ABCDEF', targetId: 'tool/linux-amd64',
        payload: expect.objectContaining({ size: pkg.length }) }) }]);
    });

    it('a package over the device tenant\'s max_software_package_bytes is not served (404, not audited)', async () => {
      const records: any[] = [];
      await expect(controllerWith(1024, records).artifact(device as any, 'ARTIFACT_KIND_SOFTWARE_PACKAGE', 'tool', 'linux', 'amd64', response() as any))
        .rejects.toMatchObject({ status: 404 });
      expect(records).toEqual([]);
    });
  });

  it('AuditThrottle: one record per key per window, carrying how many were suppressed', () => {
    const t = new AuditThrottle(60_000, 3);
    expect(t.hit('a', 0)).toEqual({ emit: true, suppressed: 0 });
    expect(t.hit('a', 1000).emit).toBe(false);
    expect(t.hit('a', 2000).emit).toBe(false);
    expect(t.hit('b', 2000).emit).toBe(true);
    expect(t.hit('a', 61_000)).toEqual({ emit: true, suppressed: 2 });
    for (const k of ['c', 'd', 'e', 'f']) expect(t.hit(k, 61_500).emit).toBe(true); // bounded: oldest keys evicted
  });
});

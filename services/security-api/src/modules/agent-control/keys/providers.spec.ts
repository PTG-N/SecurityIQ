import { X509Certificate, generateKeyPairSync } from 'crypto';
import { mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { loadAgentControlConfig } from '../agent-control.config';
import { buildCsr, buildSelfSignedCa, parseAndVerifyCsr } from '../wire/x509';
import { DeviceCaService } from './device-ca.service';
import { DeviceCaUnavailableError, FileCommandKeyProvider, FileDeviceCaProvider } from './providers';

function caFiles(curve: 'ed25519' | 'p256', mismatch = false) {
  const gen = () => (curve === 'ed25519' ? generateKeyPairSync('ed25519') : generateKeyPairSync('ec', { namedCurve: 'P-256' })).privateKey;
  const key = gen();
  const dir = mkdtempSync(join(tmpdir(), 'siq-ca-'));
  writeFileSync(join(dir, 'ca.key'), key.export({ format: 'pem', type: 'pkcs8' }) as string);
  writeFileSync(join(dir, 'ca.crt'), buildSelfSignedCa(mismatch ? gen() : key, 'Dev CA', new Date(), 86400));
  return { keyFile: join(dir, 'ca.key'), certFile: join(dir, 'ca.crt'), key };
}

describe('file-backed providers (development and test only)', () => {
  it.each(['ed25519', 'p256'] as const)('issue client certificates with an %s CA', async (curve) => {
    const f = caFiles(curve);
    const p = new FileDeviceCaProvider({ keyFile: f.keyFile, certFile: f.certFile, production: false, lifetimeSeconds: 3600 });
    const ca = await p.caFor('t');
    const { privateKey } = generateKeyPairSync('ed25519');
    const cert = await ca!.issue(parseAndVerifyCsr(buildCsr(privateKey, 'DEV-0123456789ABCDEF')).spki, 'DEV-0123456789ABCDEF', 't', new Date());
    expect(new X509Certificate(cert.der).verify(ca!.ca.x509.publicKey)).toBe(true);
    expect(new X509Certificate(cert.der).checkIssued(ca!.ca.x509)).toBe(true);
  });

  it('refuse production, by config or by the live environment', async () => {
    const f = caFiles('ed25519');
    await expect(new FileDeviceCaProvider({ ...f, production: true, lifetimeSeconds: 60 }).caFor('t')).rejects.toBeInstanceOf(DeviceCaUnavailableError);
    await expect(new FileCommandKeyProvider({ file: '/nonexistent', production: true }).signerFor('t')).rejects.toThrow(/production/);
    const before = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      await expect(new FileDeviceCaProvider({ ...f, production: false, lifetimeSeconds: 60 }).caFor('t')).rejects.toThrow(/production/);
    } finally {
      process.env.NODE_ENV = before;
    }
  });

  it('refuse a CA key that does not match its certificate', async () => {
    const f = caFiles('p256', true);
    await expect(new FileDeviceCaProvider({ ...f, production: false, lifetimeSeconds: 60 }).caFor('t')).rejects.toThrow(/does not match/);
  });

  it('DeviceCaService turns provider failures into NULL (certificate stays pending), never a fallback', async () => {
    const f = caFiles('ed25519');
    const prod = new DeviceCaService(loadAgentControlConfig({
      NODE_ENV: 'production', AGENT_DEVICE_CA_KEY_FILE: f.keyFile, AGENT_DEVICE_CA_CERT_FILE: f.certFile }));
    expect(await prod.caFor('t')).toBeNull();
    const dev = new DeviceCaService(loadAgentControlConfig({
      NODE_ENV: 'development', AGENT_DEVICE_CA_KEY_FILE: f.keyFile, AGENT_DEVICE_CA_CERT_FILE: f.certFile }));
    expect(await dev.caFor('t')).not.toBeNull();
    expect(await new DeviceCaService(loadAgentControlConfig({ AGENT_DEVICE_CA_PROVIDER: 'kms' })).caFor('t')).toBeNull();
  });
});

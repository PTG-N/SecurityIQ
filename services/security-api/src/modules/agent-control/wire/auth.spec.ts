import { X509Certificate, generateKeyPairSync } from 'crypto';
import { deviceIdFromPublicKey, rawPublicKey, signEd25519 } from './ed25519';
import { TokenBucketLimiter } from './rate-limit';
import { resolveClientCert, verifyRequestSignature } from './request-auth';
import { generateEnrolmentToken, hashEnrolmentToken, parseEnrolmentToken } from './tokens';
import {
  buildCsr, buildSelfSignedCa, issueClientCertificate, parseAndVerifyCsr, parseCaCertificate,
} from './x509';

describe('enrolment tokens', () => {
  const tenant = '5f0c6a3e-2f7d-4a59-9a43-0b1b2c3d4e5f';

  it('carry the tenant and are stored only as a hash', () => {
    const { token, hash } = generateEnrolmentToken(tenant);
    expect(parseEnrolmentToken(token)).toEqual({ tenantId: tenant });
    expect(hashEnrolmentToken(token)).toBe(hash);
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(token).not.toContain(hash);
  });

  it('reject malformed tokens before any lookup', () => {
    for (const t of ['', 'x', 'siqe1.not-a-uuid.AAAA', `siqe2.${tenant}.${'A'.repeat(43)}`, `siqe1.${tenant}.short`, 42]) {
      expect(parseEnrolmentToken(t)).toBeNull();
    }
  });
});

describe('request signatures', () => {
  const { privateKey } = generateKeyPairSync('ed25519');
  const pub = rawPublicKey(privateKey);
  const body = Buffer.from('{"heartbeat":{}}');
  const input = {
    method: 'POST', pathWithQuery: '/api/v1/agent-control/session', rawBody: body,
    headerDevice: deviceIdFromPublicKey(pub), headerPublicKey: pub.toString('hex'),
    headerSignature: signEd25519(privateKey, body).toString('hex'),
  };

  it('verify against the enrolled key only', () => {
    expect(verifyRequestSignature(input, pub.toString('hex')).ok).toBe(true);
    const other = rawPublicKey(generateKeyPairSync('ed25519').privateKey).toString('hex');
    expect(verifyRequestSignature(input, other).reason).toMatch(/enrolled key/);
  });

  it('refuse a changed body, a missing raw body and a forged device header', () => {
    expect(verifyRequestSignature({ ...input, rawBody: Buffer.from('{}') }, pub.toString('hex')).ok).toBe(false);
    expect(verifyRequestSignature({ ...input, rawBody: undefined }, pub.toString('hex')).reason).toMatch(/raw request body/);
    expect(verifyRequestSignature({ ...input, headerDevice: 'DEV-0000000000000000' }, pub.toString('hex')).ok).toBe(false);
  });

  it('cover path and query for GET, exactly as sent', () => {
    const uri = '/api/v1/agent-control/artifacts/ARTIFACT_KIND_RULE_BUNDLE/2?platform=linux&arch=amd64';
    const get = { ...input, method: 'GET', rawBody: undefined, pathWithQuery: uri,
      headerSignature: signEd25519(privateKey, Buffer.from(uri)).toString('hex') };
    expect(verifyRequestSignature(get, pub.toString('hex')).ok).toBe(true);
    expect(verifyRequestSignature({ ...get, pathWithQuery: uri.replace('amd64', 'arm64') }, pub.toString('hex')).ok).toBe(false);
  });
});

describe('client certificate header', () => {
  const fp = 'ab'.repeat(32);
  const base = { remoteAddress: '10.0.0.5', forwardedFingerprint: fp, socketFingerprint: undefined, trustedProxies: ['10.0.0.5'], required: true };

  it('is accepted only from a trusted proxy address', () => {
    expect(resolveClientCert(base)).toEqual({ ok: true, reason: 'proxy-verified certificate', fingerprint: fp });
    expect(resolveClientCert({ ...base, remoteAddress: '::ffff:10.0.0.5' }).ok).toBe(true);
    expect(resolveClientCert({ ...base, remoteAddress: '10.0.0.9' }).ok).toBe(false);
  });

  it('is required when configured, optional otherwise', () => {
    expect(resolveClientCert({ ...base, forwardedFingerprint: undefined }).ok).toBe(false);
    expect(resolveClientCert({ ...base, forwardedFingerprint: undefined, required: false }).ok).toBe(true);
  });
});

describe('per-device rate limit', () => {
  it('allows a burst then refills', () => {
    const l = new TokenBucketLimiter({ ratePerSecond: 1, burst: 2 });
    expect([l.take('d', 0), l.take('d', 0), l.take('d', 0)]).toEqual([true, true, false]);
    expect(l.take('d', 1000)).toBe(true);
  });
});

describe('device CA', () => {
  const now = new Date();
  const { privateKey: caKey } = generateKeyPairSync('ed25519');
  const ca = parseCaCertificate(Buffer.from(buildSelfSignedCa(caKey, 'SecurityIQ Device CA (test)', now, 86400)));

  it('issues a clientAuth certificate for the CSR key, CN = device id, verifiable by node:crypto', () => {
    const { privateKey: devKey } = generateKeyPairSync('ed25519');
    const device = deviceIdFromPublicKey(rawPublicKey(devKey));
    const csr = parseAndVerifyCsr(buildCsr(devKey, 'whatever-the-device-asks-for'));
    const cert = issueClientCertificate({ ca, caKey, spki: csr.spki, deviceId: device, tenantId: 't', now, lifetimeSeconds: 3600 });
    const x = new X509Certificate(cert.pem);
    expect(x.verify(ca.x509.publicKey)).toBe(true);
    expect(x.checkIssued(ca.x509)).toBe(true);
    expect(x.subject).toContain(`CN=${device}`);
    expect(x.ca).toBe(false);
    expect(x.fingerprint256.replace(/:/g, '').toLowerCase()).toBe(cert.fingerprintSha256);
  });

  it('refuses a CSR whose signature does not verify', () => {
    const { privateKey: devKey } = generateKeyPairSync('ed25519');
    const csr = buildCsr(devKey, 'x');
    csr[csr.length - 1] ^= 1;
    expect(() => parseAndVerifyCsr(csr)).toThrow(/does not verify/);
  });

  it('refuses non-Ed25519 CSRs', () => {
    expect(() => parseAndVerifyCsr(Buffer.from('3003020100', 'hex'))).toThrow();
  });
});

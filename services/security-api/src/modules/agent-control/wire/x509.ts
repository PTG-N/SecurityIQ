/**
 * Minimal X.509 for the per-tenant device CA: parse and verify an Ed25519
 * PKCS#10 CSR, and issue an Ed25519-signed client certificate.
 *
 * node:crypto can PARSE certificates (X509Certificate) but cannot read a CSR
 * or build a certificate, and the agent is standard-library only, so a
 * third-party ASN.1 package is not an option on the server either without the
 * architect's approval. The subset needed here is small and fully pinned by
 * tests: Ed25519 device keys only; the CA itself may be Ed25519 (file-backed,
 * development) or ECDSA P-256 with SHA-256 (a non-exportable Azure Key Vault
 * HSM key, which cannot hold Ed25519 — see
 * docs/agent/proposals/control-plane-kms.md). DER only, a fixed extension set.
 *
 * What the CA does NOT take from the CSR: the subject. The certificate's
 * subject is always CN=<device id>, OU=tenant:<tenant id>, chosen by the
 * server, so a device cannot ask for someone else's name.
 */
import { KeyObject, X509Certificate, createHash, createPublicKey, randomBytes, sign, verify } from 'node:crypto';

// ── DER primitives ───────────────────────────────────────────────────────────

export interface Tlv {
  tag: number;
  /** Offset of the tag byte. */
  start: number;
  /** Offset of the first content byte. */
  valueStart: number;
  /** Offset one past the last content byte. */
  end: number;
}

export function readTlv(buf: Buffer, offset: number): Tlv {
  if (offset + 2 > buf.length) throw new Error('DER: truncated');
  const tag = buf[offset];
  if ((tag & 0x1f) === 0x1f) throw new Error('DER: multi-byte tags unsupported');
  let len = buf[offset + 1];
  let p = offset + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error('DER: unsupported length');
    if (p + n > buf.length) throw new Error('DER: truncated length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[p + i];
    if (len < 0x80) throw new Error('DER: non-minimal length');
    p += n;
  }
  if (p + len > buf.length) throw new Error('DER: truncated value');
  return { tag, start: offset, valueStart: p, end: p + len };
}

export function children(buf: Buffer, parent: Tlv): Tlv[] {
  const out: Tlv[] = [];
  let p = parent.valueStart;
  while (p < parent.end) {
    const t = readTlv(buf, p);
    if (t.end > parent.end) throw new Error('DER: child overruns parent');
    out.push(t);
    p = t.end;
  }
  return out;
}

const raw = (buf: Buffer, t: Tlv): Buffer => buf.subarray(t.start, t.end);
const value = (buf: Buffer, t: Tlv): Buffer => buf.subarray(t.valueStart, t.end);

function encLength(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  while (n > 0) { bytes.unshift(n & 0xff); n = Math.floor(n / 256); }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

export function tlv(tag: number, ...content: Buffer[]): Buffer {
  const body = Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), encLength(body.length), body]);
}

const SEQ = (...c: Buffer[]) => tlv(0x30, ...c);
const SET = (...c: Buffer[]) => tlv(0x31, ...c);
const OCTETS = (b: Buffer) => tlv(0x04, b);
const BITS = (b: Buffer) => tlv(0x03, Buffer.from([0]), b);
const UTF8 = (s: string) => tlv(0x0c, Buffer.from(s, 'utf8'));
const BOOL_TRUE = Buffer.from([0x01, 0x01, 0xff]);

// OIDs, DER-encoded including tag.
const OID_ED25519 = Buffer.from('06032b6570', 'hex');
const OID_CN = Buffer.from('0603550403', 'hex');
const OID_OU = Buffer.from('060355040b', 'hex');
const OID_BASIC_CONSTRAINTS = Buffer.from('0603551d13', 'hex');
const OID_KEY_USAGE = Buffer.from('0603551d0f', 'hex');
const OID_EXT_KEY_USAGE = Buffer.from('0603551d25', 'hex');
const OID_SKI = Buffer.from('0603551d0e', 'hex');
const OID_AKI = Buffer.from('0603551d23', 'hex');
const OID_CLIENT_AUTH = Buffer.from('06082b06010505070302', 'hex');

const ALG_ED25519 = SEQ(OID_ED25519);
const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
/** ecdsa-with-SHA256 (1.2.840.10045.4.3.2), parameters absent (RFC 5758). */
const ALG_ECDSA_SHA256 = SEQ(Buffer.from('06082a8648ce3d040302', 'hex'));
/** SubjectPublicKeyInfo prefix for an uncompressed P-256 point. */
export const SPKI_P256_PREFIX = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');

/** How the device CA signs: the algorithm and a (possibly remote) signing function. */
export interface CaSigner {
  algorithm: 'ed25519' | 'ecdsa-p256-sha256';
  /**
   * Sign the DER TBSCertificate. Returns the X.509 signatureValue bytes:
   * 64 raw bytes for Ed25519, a DER ECDSA-Sig-Value for ECDSA.
   */
  sign(tbs: Buffer): Promise<Buffer>;
}

function algorithmIdentifier(alg: CaSigner['algorithm']): Buffer {
  return alg === 'ed25519' ? ALG_ED25519 : ALG_ECDSA_SHA256;
}

function derUnsignedInteger(b: Buffer): Buffer {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  let v = b.subarray(i);
  if (v[0] & 0x80) v = Buffer.concat([Buffer.from([0]), v]);
  return tlv(0x02, v);
}

/** JOSE/Key Vault ECDSA signature (r || s, 32 bytes each for P-256) → DER ECDSA-Sig-Value. */
export function ecdsaRawToDer(rawSig: Buffer): Buffer {
  if (rawSig.length !== 64) throw new Error('ECDSA P-256 signature must be 64 bytes (r || s)');
  return SEQ(derUnsignedInteger(rawSig.subarray(0, 32)), derUnsignedInteger(rawSig.subarray(32)));
}

/** A CaSigner over a local KeyObject (Ed25519 or P-256). Development and tests. */
export function localCaSigner(key: KeyObject): CaSigner {
  if (key.asymmetricKeyType === 'ed25519') {
    return { algorithm: 'ed25519', sign: async (tbs) => sign(null, tbs, key) };
  }
  if (key.asymmetricKeyType === 'ec' && (key.asymmetricKeyDetails as any)?.namedCurve === 'prime256v1') {
    return { algorithm: 'ecdsa-p256-sha256', sign: async (tbs) => sign('sha256', tbs, key) };
  }
  throw new Error('device CA key must be Ed25519 or ECDSA P-256');
}

function ext(oid: Buffer, critical: boolean, inner: Buffer): Buffer {
  return critical ? SEQ(oid, BOOL_TRUE, OCTETS(inner)) : SEQ(oid, OCTETS(inner));
}

function time(d: Date): Buffer {
  const iso = d.toISOString(); // YYYY-MM-DDTHH:MM:SS.sssZ
  const y = d.getUTCFullYear();
  const compact = iso.slice(0, 19).replace(/[-:T]/g, '') + 'Z'; // YYYYMMDDHHMMSSZ
  // RFC 5280: UTCTime through 2049, GeneralizedTime from 2050.
  return y < 2050 ? tlv(0x17, Buffer.from(compact.slice(2), 'ascii')) : tlv(0x18, Buffer.from(compact, 'ascii'));
}

function positiveSerial(): Buffer {
  const b = randomBytes(16);
  b[0] = (b[0] & 0x7f) | 0x01; // positive, minimal, non-zero
  return tlv(0x02, b);
}

/** Subject key identifier: first 20 bytes of SHA-256 over the raw public key. */
function keyId(rawPub: Buffer): Buffer {
  return createHash('sha256').update(rawPub).digest().subarray(0, 20);
}

function toPem(der: Buffer, label: string): string {
  const b64 = der.toString('base64').replace(/(.{64})/g, '$1\n').replace(/\n$/, '');
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

/** Accept PEM text or DER bytes. */
export function pemOrDer(input: Buffer, label: string): Buffer {
  const text = input.toString('latin1');
  const m = text.match(new RegExp(`-----BEGIN ${label}-----([\\s\\S]*?)-----END ${label}-----`));
  if (m) return Buffer.from(m[1].replace(/\s+/g, ''), 'base64');
  return input;
}

// ── CSR ──────────────────────────────────────────────────────────────────────

export interface ParsedCsr {
  /** Subject commonName, or '' when the CSR has none. Informational: the CA never copies the subject. */
  commonName: string;
  /** Raw 32-byte Ed25519 public key from the CSR. */
  publicKey: Buffer;
  /** DER SubjectPublicKeyInfo, copied verbatim into the certificate. */
  spki: Buffer;
}

/** Parse an Ed25519 PKCS#10 CSR and verify its self-signature (proof of possession). */
export function parseAndVerifyCsr(input: Buffer): ParsedCsr {
  const der = pemOrDer(input, 'CERTIFICATE REQUEST');
  if (der.length > 4096) throw new Error('CSR too large');
  const top = readTlv(der, 0);
  if (top.tag !== 0x30 || top.end !== der.length) throw new Error('CSR: not a single DER SEQUENCE');
  const [info, alg, sig] = children(der, top);
  if (!info || !alg || !sig || info.tag !== 0x30 || alg.tag !== 0x30 || sig.tag !== 0x03) throw new Error('CSR: malformed');
  if (!raw(der, alg).equals(ALG_ED25519)) throw new Error('CSR: signature algorithm must be Ed25519');

  const infoKids = children(der, info);
  if (infoKids.length < 3) throw new Error('CSR: malformed info');
  const version = infoKids[0];
  if (version.tag !== 0x02 || !value(der, version).equals(Buffer.from([0]))) throw new Error('CSR: unsupported version');
  const spkiTlv = infoKids[2];
  const spki = raw(der, spkiTlv);
  if (spki.length !== 44 || !spki.subarray(0, 12).equals(SPKI_ED25519_PREFIX)) throw new Error('CSR: key must be Ed25519');
  const publicKey = Buffer.from(spki.subarray(12));

  const sigBits = value(der, sig);
  if (sigBits.length !== 65 || sigBits[0] !== 0) throw new Error('CSR: malformed signature');
  const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  if (!verify(null, raw(der, info), key, sigBits.subarray(1))) throw new Error('CSR: signature does not verify');
  return { publicKey, spki: Buffer.from(spki), commonName: subjectCommonName(der, infoKids[1]) };
}

/** First commonName (2.5.4.3) in an X.501 Name; '' when absent or not a string type. */
function subjectCommonName(der: Buffer, name: Tlv): string {
  if (!name || name.tag !== 0x30) return '';
  for (const rdn of children(der, name)) {
    if (rdn.tag !== 0x31) continue;
    for (const atv of children(der, rdn)) {
      const [oid, val] = children(der, atv);
      if (oid && val && raw(der, oid).equals(OID_CN) && [0x0c, 0x13, 0x16].includes(val.tag)) {
        return value(der, val).toString(val.tag === 0x0c ? 'utf8' : 'latin1');
      }
    }
  }
  return '';
}

/** Build an Ed25519 CSR. Used by tests and the self-check to play the agent. */
export function buildCsr(privateKey: KeyObject, commonName: string): Buffer {
  const spki = createPublicKey(privateKey).export({ format: 'der', type: 'spki' }) as Buffer;
  const info = SEQ(tlv(0x02, Buffer.from([0])), SEQ(SET(SEQ(OID_CN, UTF8(commonName)))), spki, tlv(0xa0));
  return SEQ(info, ALG_ED25519, BITS(sign(null, info, privateKey)));
}

// ── CA certificate parsing ─────────────────────────────────────────────────

export interface ParsedCaCert {
  der: Buffer;
  subject: Buffer;
  /** Ed25519: raw 32 bytes. P-256: the uncompressed point (65 bytes). */
  publicKey: Buffer;
  keyAlgorithm: 'ed25519' | 'ecdsa-p256';
  /** DER SubjectPublicKeyInfo of the CA key. */
  spki: Buffer;
  subjectKeyId: Buffer | null;
  x509: X509Certificate;
}

export function parseCaCertificate(input: Buffer): ParsedCaCert {
  const der = pemOrDer(input, 'CERTIFICATE');
  const x509 = new X509Certificate(der);
  if (!x509.ca) throw new Error('device CA certificate is not a CA (basicConstraints CA:FALSE)');
  const top = readTlv(der, 0);
  const tbs = children(der, top)[0];
  const kids = children(der, tbs);
  let i = 0;
  if (kids[0].tag === 0xa0) i = 1; // explicit version
  // serial, signature, issuer, validity, subject, spki
  const subject = raw(der, kids[i + 4]);
  const spki = raw(der, kids[i + 5]);
  let keyAlgorithm: ParsedCaCert['keyAlgorithm'];
  let publicKey: Buffer;
  if (spki.length === 44 && spki.subarray(0, 12).equals(SPKI_ED25519_PREFIX)) {
    keyAlgorithm = 'ed25519';
    publicKey = Buffer.from(spki.subarray(12));
  } else if (spki.length === 91 && spki.subarray(0, 26).equals(SPKI_P256_PREFIX)) {
    keyAlgorithm = 'ecdsa-p256';
    publicKey = Buffer.from(spki.subarray(26));
  } else {
    throw new Error('device CA key must be Ed25519 or ECDSA P-256');
  }
  let subjectKeyId: Buffer | null = null;
  const extsWrapper = kids.find((k) => k.tag === 0xa3);
  if (extsWrapper) {
    const exts = children(der, children(der, extsWrapper)[0]);
    for (const e of exts) {
      const parts = children(der, e);
      if (raw(der, parts[0]).equals(OID_SKI)) {
        const octet = parts[parts.length - 1];
        const inner = readTlv(der, octet.valueStart);
        subjectKeyId = Buffer.from(value(der, inner));
      }
    }
  }
  return { der, subject: Buffer.from(subject), publicKey, keyAlgorithm, spki: Buffer.from(spki), subjectKeyId, x509 };
}

// ── Issuance ─────────────────────────────────────────────────────────────────

export interface IssuedCertificate {
  pem: string;
  der: Buffer;
  serialHex: string;
  fingerprintSha256: string;
  notBefore: Date;
  notAfter: Date;
}

export interface IssueOptions {
  ca: ParsedCaCert;
  caKey: KeyObject;
  spki: Buffer;
  deviceId: string;
  tenantId: string;
  now: Date;
  lifetimeSeconds: number;
}

export interface IssueWithOptions extends Omit<IssueOptions, 'caKey'> {
  signer: CaSigner;
}

/** Issue a client certificate: CN=device id, clientAuth only, not a CA. Local key. */
export function issueClientCertificate(o: IssueOptions): IssuedCertificate {
  if (o.caKey.asymmetricKeyType !== 'ed25519') throw new Error('synchronous issuance needs an Ed25519 CA key; use issueClientCertificateWith');
  const { tbs, notBefore, notAfter, serialHex } = buildClientTbs(o, 'ed25519');
  return finish(tbs, 'ed25519', sign(null, tbs, o.caKey), serialHex, notBefore, notAfter);
}

/**
 * Issue a client certificate with any CA signer (local or KMS). The signature
 * is checked against the CA certificate's key before the certificate is
 * returned, so a KMS that signs with the wrong key cannot produce a
 * certificate the server would record.
 */
export async function issueClientCertificateWith(o: IssueWithOptions): Promise<IssuedCertificate> {
  const expected = o.ca.keyAlgorithm === 'ed25519' ? 'ed25519' : 'ecdsa-p256-sha256';
  if (o.signer.algorithm !== expected) throw new Error(`CA signer is ${o.signer.algorithm} but the CA certificate key is ${o.ca.keyAlgorithm}`);
  const { tbs, notBefore, notAfter, serialHex } = buildClientTbs(o, o.signer.algorithm);
  const signature = await o.signer.sign(tbs);
  const caKey = createPublicKey({ key: o.ca.spki, format: 'der', type: 'spki' });
  const ok = o.signer.algorithm === 'ed25519'
    ? verify(null, tbs, caKey, signature)
    : verify('sha256', tbs, { key: caKey, dsaEncoding: 'der' }, signature);
  if (!ok) throw new Error('CA signature does not verify with the CA certificate key');
  return finish(tbs, o.signer.algorithm, signature, serialHex, notBefore, notAfter);
}

function buildClientTbs(o: Omit<IssueOptions, 'caKey'>, alg: CaSigner['algorithm']) {
  if (o.spki.length !== 44 || !o.spki.subarray(0, 12).equals(SPKI_ED25519_PREFIX)) throw new Error('device key must be Ed25519');
  const notBefore = new Date(Math.floor(o.now.getTime() / 1000) * 1000 - 5 * 60_000); // tolerate clock skew
  const notAfter = new Date(Math.floor(o.now.getTime() / 1000) * 1000 + o.lifetimeSeconds * 1000);
  const rawPub = o.spki.subarray(12);
  const serial = positiveSerial();
  const exts = [
    ext(OID_BASIC_CONSTRAINTS, true, SEQ()),
    ext(OID_KEY_USAGE, true, tlv(0x03, Buffer.from([0x07, 0x80]))), // digitalSignature
    ext(OID_EXT_KEY_USAGE, false, SEQ(OID_CLIENT_AUTH)),
    ext(OID_SKI, false, OCTETS(keyId(rawPub))),
  ];
  if (o.ca.subjectKeyId) exts.push(ext(OID_AKI, false, SEQ(tlv(0x80, o.ca.subjectKeyId))));
  const tbs = SEQ(
    tlv(0xa0, tlv(0x02, Buffer.from([2]))),
    serial,
    algorithmIdentifier(alg),
    o.ca.subject,
    SEQ(time(notBefore), time(notAfter)),
    SEQ(SET(SEQ(OID_CN, UTF8(o.deviceId))), SET(SEQ(OID_OU, UTF8(`tenant:${o.tenantId}`)))),
    o.spki,
    tlv(0xa3, SEQ(...exts)),
  );
  return { tbs, notBefore, notAfter, serialHex: value(serial, readTlv(serial, 0)).toString('hex') };
}

function finish(tbs: Buffer, alg: CaSigner['algorithm'], signature: Buffer, serialHex: string, notBefore: Date, notAfter: Date): IssuedCertificate {
  const der = SEQ(tbs, algorithmIdentifier(alg), BITS(signature));
  return {
    pem: toPem(der, 'CERTIFICATE'),
    der,
    serialHex,
    fingerprintSha256: createHash('sha256').update(der).digest('hex'),
    notBefore,
    notAfter,
  };
}

/**
 * Self-signed P-256 device CA whose private key stays in an HSM (Key Vault /
 * Managed HSM): the same certificate shape as buildSelfSignedCa, signed by
 * `signer` (ES256, DER signature) over the CA's own SPKI. The signature is
 * verified with that SPKI before the PEM is returned. Used once per tenant by
 * tools/make-device-ca.ts.
 */
export async function buildSelfSignedCaWith(
  spki: Buffer, signer: CaSigner, commonName: string, now: Date, lifetimeSeconds: number,
): Promise<string> {
  if (signer.algorithm !== 'ecdsa-p256-sha256') throw new Error('an HSM device CA must be ECDSA P-256 (ES256)');
  const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'ec' || (key.asymmetricKeyDetails as { namedCurve?: string } | undefined)?.namedCurve !== 'prime256v1') {
    throw new Error('the CA public key must be P-256');
  }
  const name = SEQ(SET(SEQ(OID_CN, UTF8(commonName))));
  const tbs = SEQ(
    tlv(0xa0, tlv(0x02, Buffer.from([2]))),
    positiveSerial(),
    ALG_ECDSA_SHA256,
    name,
    SEQ(time(new Date(now.getTime() - 60_000)), time(new Date(now.getTime() + lifetimeSeconds * 1000))),
    name,
    spki,
    tlv(0xa3, SEQ(
      ext(OID_BASIC_CONSTRAINTS, true, SEQ(BOOL_TRUE)),
      ext(OID_KEY_USAGE, true, tlv(0x03, Buffer.from([0x01, 0x06]))), // keyCertSign, cRLSign
      ext(OID_SKI, false, OCTETS(keyId(spki))),
    )),
  );
  const sig = await signer.sign(tbs);
  if (!verify('sha256', tbs, { key, dsaEncoding: 'der' }, sig)) throw new Error('the HSM signature does not verify with the CA public key');
  return toPem(SEQ(tbs, ALG_ECDSA_SHA256, BITS(sig)), 'CERTIFICATE');
}

/**
 * Self-signed CA for development and tests (Ed25519 or P-256 KeyObject).
 * Never used in production: there the CA certificate is made once, offline or
 * by Key Vault, and only its PEM is configured.
 */
export function buildSelfSignedCa(caKey: KeyObject, commonName: string, now: Date, lifetimeSeconds: number): string {
  const ed = caKey.asymmetricKeyType === 'ed25519';
  const spki = createPublicKey(caKey).export({ format: 'der', type: 'spki' }) as Buffer;
  const name = SEQ(SET(SEQ(OID_CN, UTF8(commonName))));
  const alg = ed ? ALG_ED25519 : ALG_ECDSA_SHA256;
  const tbs = SEQ(
    tlv(0xa0, tlv(0x02, Buffer.from([2]))),
    positiveSerial(),
    alg,
    name,
    SEQ(time(new Date(now.getTime() - 60_000)), time(new Date(now.getTime() + lifetimeSeconds * 1000))),
    name,
    spki,
    tlv(0xa3, SEQ(
      ext(OID_BASIC_CONSTRAINTS, true, SEQ(BOOL_TRUE)),
      ext(OID_KEY_USAGE, true, tlv(0x03, Buffer.from([0x01, 0x06]))), // keyCertSign, cRLSign
      ext(OID_SKI, false, OCTETS(keyId(ed ? spki.subarray(12) : spki))),
    )),
  );
  const sig = ed ? sign(null, tbs, caKey) : sign('sha256', tbs, caKey);
  return toPem(SEQ(tbs, alg, BITS(sig)), 'CERTIFICATE');
}

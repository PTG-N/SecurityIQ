/**
 * Minimal X.509 for the per-tenant device CA: parse and verify an Ed25519
 * PKCS#10 CSR, and issue an Ed25519-signed client certificate.
 *
 * node:crypto can PARSE certificates (X509Certificate) but cannot read a CSR
 * or build a certificate, and the agent is standard-library only, so a
 * third-party ASN.1 package is not an option on the server either without the
 * architect's approval. The subset needed here is small and fully pinned by
 * tests: only Ed25519 keys and signatures, DER only, a fixed extension set.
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
  return { publicKey, spki: Buffer.from(spki) };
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
  publicKey: Buffer;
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
  if (spki.length !== 44 || !spki.subarray(0, 12).equals(SPKI_ED25519_PREFIX)) throw new Error('device CA key must be Ed25519');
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
  return { der, subject: Buffer.from(subject), publicKey: Buffer.from(spki.subarray(12)), subjectKeyId, x509 };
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

/** Issue a client certificate: CN=device id, clientAuth only, not a CA. */
export function issueClientCertificate(o: IssueOptions): IssuedCertificate {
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
    ALG_ED25519,
    o.ca.subject,
    SEQ(time(notBefore), time(notAfter)),
    SEQ(SET(SEQ(OID_CN, UTF8(o.deviceId))), SET(SEQ(OID_OU, UTF8(`tenant:${o.tenantId}`)))),
    o.spki,
    tlv(0xa3, SEQ(...exts)),
  );
  const der = SEQ(tbs, ALG_ED25519, BITS(sign(null, tbs, o.caKey)));
  const serialHex = value(serial, readTlv(serial, 0)).toString('hex');
  return {
    pem: toPem(der, 'CERTIFICATE'),
    der,
    serialHex,
    fingerprintSha256: createHash('sha256').update(der).digest('hex'),
    notBefore,
    notAfter,
  };
}

/** Self-signed Ed25519 CA for development and tests. Never used in production. */
export function buildSelfSignedCa(caKey: KeyObject, commonName: string, now: Date, lifetimeSeconds: number): string {
  const spki = createPublicKey(caKey).export({ format: 'der', type: 'spki' }) as Buffer;
  const name = SEQ(SET(SEQ(OID_CN, UTF8(commonName))));
  const tbs = SEQ(
    tlv(0xa0, tlv(0x02, Buffer.from([2]))),
    positiveSerial(),
    ALG_ED25519,
    name,
    SEQ(time(new Date(now.getTime() - 60_000)), time(new Date(now.getTime() + lifetimeSeconds * 1000))),
    name,
    spki,
    tlv(0xa3, SEQ(
      ext(OID_BASIC_CONSTRAINTS, true, SEQ(BOOL_TRUE)),
      ext(OID_KEY_USAGE, true, tlv(0x03, Buffer.from([0x01, 0x06]))), // keyCertSign, cRLSign
      ext(OID_SKI, false, OCTETS(keyId(spki.subarray(12)))),
    )),
  );
  return toPem(SEQ(tbs, ALG_ED25519, BITS(sign(null, tbs, caKey))), 'CERTIFICATE');
}

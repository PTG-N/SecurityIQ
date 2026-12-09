/**
 * Request authentication rules for agent calls (docs/agent/WIRE.md §Authentication).
 *
 * 1. Request signature: X-SecurityIQ-Device, X-SecurityIQ-PublicKey (hex) and
 *    X-SecurityIQ-Signature (hex Ed25519 over the raw body; over the path —
 *    including any query string — for GET). The key must equal the enrolled one.
 * 2. Client certificate: either the TLS socket's own verified peer certificate,
 *    or `X-Client-Cert-Sha256` — accepted ONLY from a configured proxy address.
 *    The fingerprint must belong to a live certificate issued to this device.
 *
 * Pure: the guard gathers the inputs, this decides. Every failure is a reason
 * string for the server log; the caller only ever sees 401 + request id.
 */
import { timingSafeEqual } from 'node:crypto';
import { deviceIdFromPublicKey, fromHex, verifyEd25519 } from './ed25519';

export const DEVICE_ID_RE = /^DEV-[0-9A-F]{16}$/;

export interface SignatureInput {
  method: string;
  /** req.originalUrl: path plus query string, exactly as the agent signed it. */
  pathWithQuery: string;
  rawBody: Buffer | undefined;
  headerDevice: string | undefined;
  headerPublicKey: string | undefined;
  headerSignature: string | undefined;
}

export interface SignatureVerdict {
  ok: boolean;
  reason: string;
  deviceId?: string;
}

/** Header-only checks, done BEFORE any database lookup. */
export function precheckSignature(i: SignatureInput): SignatureVerdict {
  if (!i.headerDevice || !DEVICE_ID_RE.test(i.headerDevice)) return { ok: false, reason: 'missing or malformed device header' };
  const pub = fromHex(i.headerPublicKey, 32);
  if (!pub) return { ok: false, reason: 'missing or malformed public key header' };
  // The device id is derived from the key; a mismatch is a forged header.
  if (deviceIdFromPublicKey(pub) !== i.headerDevice) return { ok: false, reason: 'device id does not match public key' };
  if (!fromHex(i.headerSignature, 64)) return { ok: false, reason: 'missing or malformed signature header' };
  return { ok: true, reason: 'ok', deviceId: i.headerDevice };
}

/**
 * Whether the presented public key is the enrolled one (hex, as
 * device_agent.public_key stores it). The guard checks this before it reads
 * a raw body; verifyRequestSignature checks it again with the signature.
 */
export function presentedKeyIsEnrolled(i: SignatureInput, enrolledPublicKeyHex: string): boolean {
  const enrolled = fromHex(enrolledPublicKeyHex, 32);
  const presented = fromHex(i.headerPublicKey, 32);
  return !!enrolled && !!presented && timingSafeEqual(enrolled, presented);
}

/** Full check against the enrolled key (hex, as device_agent.public_key stores it). */
export function verifyRequestSignature(i: SignatureInput, enrolledPublicKeyHex: string): SignatureVerdict {
  const pre = precheckSignature(i);
  if (!pre.ok) return pre;
  const enrolled = fromHex(enrolledPublicKeyHex, 32);
  const presented = fromHex(i.headerPublicKey, 32) as Buffer;
  if (!enrolled || !timingSafeEqual(enrolled, presented)) return { ok: false, reason: 'public key does not match the enrolled key' };

  let signed: Buffer;
  if (i.method.toUpperCase() === 'GET' || i.method.toUpperCase() === 'HEAD') {
    signed = Buffer.from(i.pathWithQuery, 'utf8');
  } else {
    // No raw body means the server cannot know what was signed. Refuse.
    if (!i.rawBody) return { ok: false, reason: 'raw request body unavailable; cannot verify signature' };
    signed = i.rawBody;
  }
  const sig = fromHex(i.headerSignature, 64) as Buffer;
  if (!verifyEd25519(enrolled, signed, sig)) return { ok: false, reason: 'bad request signature' };
  return { ok: true, reason: 'ok', deviceId: pre.deviceId };
}

/** Normalise "::ffff:10.0.0.1" → "10.0.0.1" so IPv4-mapped sockets match config. */
export function normaliseAddress(addr: string | undefined): string {
  if (!addr) return '';
  return addr.startsWith('::ffff:') ? addr.slice(7) : addr;
}

/**
 * The caller's address for per-address limits: the socket peer, or — only
 * when that peer is a trusted proxy — the right-most X-Forwarded-For entry
 * that is not itself a trusted proxy (entries further left are whatever the
 * client chose to send). Without this, every request behind the
 * TLS-terminating proxy shares the proxy's one bucket.
 */
export function clientAddress(remoteAddress: string | undefined, forwardedFor: unknown, trustedProxies: string[]): string {
  const remote = normaliseAddress(remoteAddress);
  const trusted = new Set(trustedProxies.map(normaliseAddress));
  if (!trusted.has(remote) || typeof forwardedFor !== 'string' || !forwardedFor) return remote || 'unknown';
  const hops = forwardedFor.split(',').map((h) => normaliseAddress(h.trim())).filter(Boolean);
  for (let i = hops.length - 1; i >= 0; i--) {
    if (!/^[0-9A-Fa-f:.]{2,45}$/.test(hops[i])) return remote; // not an address: do not trust the header
    if (!trusted.has(hops[i])) return hops[i];
  }
  return remote;
}

export interface ClientCertInput {
  remoteAddress: string | undefined;
  /** X-Client-Cert-Sha256 header, if any. */
  forwardedFingerprint: string | undefined;
  /** Fingerprint of a verified peer certificate on a TLS socket we terminate. */
  socketFingerprint: string | undefined;
  trustedProxies: string[];
  required: boolean;
}

/**
 * Which client-certificate fingerprint (lowercase hex, no colons) applies to
 * this request, if any. A forwarded header from an UNTRUSTED address is a
 * rejection, not something to ignore: it is either a misconfiguration or an
 * attempt to vouch for a certificate the caller does not hold.
 */
export function resolveClientCert(i: ClientCertInput): { ok: boolean; reason: string; fingerprint?: string } {
  const remote = normaliseAddress(i.remoteAddress);
  const trusted = i.trustedProxies.map(normaliseAddress).includes(remote);
  if (i.forwardedFingerprint !== undefined && i.forwardedFingerprint !== '') {
    if (!trusted) return { ok: false, reason: `X-Client-Cert-Sha256 from untrusted address ${remote}` };
    const fp = normaliseFingerprint(i.forwardedFingerprint);
    if (!fp) return { ok: false, reason: 'malformed X-Client-Cert-Sha256' };
    return { ok: true, reason: 'proxy-verified certificate', fingerprint: fp };
  }
  if (i.socketFingerprint) {
    const fp = normaliseFingerprint(i.socketFingerprint);
    if (fp) return { ok: true, reason: 'TLS peer certificate', fingerprint: fp };
  }
  if (i.required) return { ok: false, reason: 'client certificate required' };
  return { ok: true, reason: 'client certificate not required' };
}

/** Accept "AB:CD:…" (Node fingerprint256) or plain hex; return lowercase hex. */
export function normaliseFingerprint(v: string): string | null {
  const hex = v.replace(/:/g, '').toLowerCase();
  return /^[0-9a-f]{64}$/.test(hex) ? hex : null;
}

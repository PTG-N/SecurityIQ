/**
 * Canonical signing encodings for the agent wire protocol (docs/agent/WIRE.md).
 *
 * DEPENDENCY-FREE on purpose: plain TypeScript and Node's Buffer only, so the
 * golden vector can be checked with `node --experimental-strip-types` without
 * node_modules (see ../__selfcheck__/README.md).
 *
 * The encoding is NOT JSON. Every field is written as
 * `<decimal byte length>:<bytes>\n`, where the length counts UTF-8 BYTES, not
 * UTF-16 code units — `é` is one JavaScript character and two bytes. Getting
 * that wrong produces a signature that verifies in TypeScript and is rejected
 * by every agent, which is exactly the failure the golden vector pins.
 */
import { createHash } from 'node:crypto';

export const COMMAND_SIGNING_DOMAIN = 'securityiq-command-v1';
export const POLICY_SIGNING_DOMAIN = 'securityiq-policy-v1';
/** SR-07: every raw-signed artefact kind (not manifests, not packages). */
export const ARTIFACT_SIGNING_DOMAIN = 'securityiq-artifact-v1';
/** SR-22: the key_rotation notice (wire/key-rotation.ts). */
export const KEY_ROTATION_SIGNING_DOMAIN = 'securityiq-key-rotation-v1';

/** One length-prefixed field. Strings are encoded as UTF-8. */
function field(value: string | Buffer): Buffer {
  const bytes = typeof value === 'string' ? Buffer.from(value, 'utf8') : value;
  return Buffer.concat([
    Buffer.from(`${bytes.length}:`, 'ascii'),
    bytes,
    Buffer.from('\n', 'ascii'),
  ]);
}

/** Concatenate fields in order. */
export function lengthPrefixed(fields: Array<string | Buffer>): Buffer {
  return Buffer.concat(fields.map(field));
}

/**
 * Compare two strings by their UTF-8 byte sequences, which is what Go's
 * sort.Strings does. JavaScript's default sort compares UTF-16 code units and
 * disagrees with Go for characters outside the BMP.
 */
export function compareUtf8(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

/** Unix seconds as a decimal string. Throws on a non-integral value. */
function unixSeconds(value: Date | number): string {
  const seconds = value instanceof Date ? value.getTime() / 1000 : value;
  if (!Number.isInteger(seconds)) {
    throw new Error(`signing timestamps must be whole Unix seconds, got ${seconds}`);
  }
  return String(seconds);
}

export interface SignableCommand {
  id: string;
  type: string;
  device_id: string;
  approval_ref?: string | null;
  /** Date (must be whole seconds) or Unix seconds. */
  issued_at: Date | number;
  expires_at: Date | number;
  params?: Record<string, string> | null;
}

/** Byte-for-byte equivalent of Go's `command.Command.SigningBytes()`. */
export function commandSigningBytes(cmd: SignableCommand): Buffer {
  const params = cmd.params ?? {};
  const keys = Object.keys(params).sort(compareUtf8);
  const fields: string[] = [
    COMMAND_SIGNING_DOMAIN,
    cmd.id,
    cmd.type,
    cmd.device_id,
    cmd.approval_ref ?? '',
    unixSeconds(cmd.issued_at),
    unixSeconds(cmd.expires_at),
    String(keys.length),
  ];
  for (const k of keys) {
    const v = params[k];
    if (typeof v !== 'string') throw new Error(`command param ${k} must be a string`);
    fields.push(k, v);
  }
  return lengthPrefixed(fields);
}

/**
 * Policy signing bytes: domain, version, number of sections, then for each
 * section sorted by name (byte order): the name, then its raw JSON bytes
 * exactly as sent on the wire (before base64).
 */
export function policySigningBytes(version: string, sections: Record<string, Buffer>): Buffer {
  const names = Object.keys(sections).sort(compareUtf8);
  const fields: Array<string | Buffer> = [POLICY_SIGNING_DOMAIN, version, String(names.length)];
  for (const name of names) {
    fields.push(name, sections[name]);
  }
  return lengthPrefixed(fields);
}

/** The worked example from docs/agent/WIRE.md, shared by the spec and the self-check. */
export const GOLDEN_COMMAND: SignableCommand = {
  id: 'cmd-1',
  type: 'QUARANTINE_FILE',
  device_id: 'DEV-0123456789ABCDEF',
  approval_ref: 'gate-7',
  issued_at: 1765195200,
  expires_at: 1765195500,
  params: { sha256: 'ab'.repeat(32), path: 'C:\\Users\\x\\évil.exe' },
};

/** Exactly the bytes Go's TestSigningBytesGolden expects. */
export const GOLDEN_COMMAND_BYTES =
  '21:securityiq-command-v1\n5:cmd-1\n15:QUARANTINE_FILE\n20:DEV-0123456789ABCDEF\n6:gate-7\n' +
  '10:1765195200\n10:1765195500\n1:2\n4:path\n20:C:\\Users\\x\\évil.exe\n6:sha256\n64:' + 'ab'.repeat(32) + '\n';

export interface SignableArtifact {
  /** Enum name, e.g. ARTIFACT_KIND_RULE_BUNDLE. */
  kind: string;
  version: string;
  /** windows | darwin | linux; 'any' (or empty) is encoded as "". */
  platform: string;
  /** amd64 | arm64; 'any' (or empty) is encoded as "". */
  arch: string;
  body: Buffer;
}

/**
 * Artefact signing bytes (SR-07; WIRE.md, core lane): length-prefixed
 * `securityiq-artifact-v1`, kind, version, platform ("" if any), arch (""
 * if any), lowercase hex SHA-256 of the body. Binds the signature to what
 * the agent asked for, so one artefact cannot be served as another kind,
 * version or platform, and the command key never signs raw stored bytes.
 * Software manifests (kind 7) keep their own domain; packages (kind 6) are
 * not signed.
 */
export function artifactSigningBytes(a: SignableArtifact): Buffer {
  const anyToEmpty = (v: string) => (v === 'any' ? '' : v ?? '');
  return lengthPrefixed([
    ARTIFACT_SIGNING_DOMAIN, a.kind, a.version, anyToEmpty(a.platform), anyToEmpty(a.arch),
    createHash('sha256').update(a.body).digest('hex'),
  ]);
}

/** Golden vector (mirrored in the agent's internal/agent update_test.go once the core lane lands it). */
export const GOLDEN_ARTIFACT: SignableArtifact = {
  kind: 'ARTIFACT_KIND_RULE_BUNDLE', version: '2026.12.09.1', platform: 'linux', arch: 'amd64', body: Buffer.from('{"rules":[]}'),
};
export const GOLDEN_ARTIFACT_BYTES =
  '22:securityiq-artifact-v1\n25:ARTIFACT_KIND_RULE_BUNDLE\n12:2026.12.09.1\n5:linux\n5:amd64\n'
  + `64:${createHash('sha256').update('{"rules":[]}').digest('hex')}\n`;

/**
 * The only byte strings the command key may sign: each starts with one of
 * the length-prefixed signing domains. Anything else (raw stored bytes, a
 * caller's payload) is refused, so the key is never a raw signing oracle.
 */
export const SIGNING_DOMAINS = [
  COMMAND_SIGNING_DOMAIN, POLICY_SIGNING_DOMAIN, ARTIFACT_SIGNING_DOMAIN, 'securityiq-software-manifest-v1',
  KEY_ROTATION_SIGNING_DOMAIN,
  // Decision 14: the access policy document each gateway receives
  // (access/access-wire.ts, Go internal/accesspolicy).
  'securityiq-access-policy-v1',
  // Decision 14: network-scanner jobs (network-scan/wire/scan-job.ts; WIRE.md "Scan job signature").
  'securityiq-scan-job-v1',
  // Decision 14 D2: the remote-assistance relay document (assist/assist-wire.ts, Go internal/assistwire).
  'securityiq-assist-relay-v1',
  // Decision 15: a telemetry profile version (detect/telemetry-profile.ts);
  // only the server verifies it, the agent receives the profile inside its signed policy.
  'securityiq-telemetry-profile-v1',
  // Lane agentctl: uninstall tokens (Go guard.TokenSigningBytes), and the
  // per-tenant offline-code key derived from a deterministic Ed25519
  // signature (agent-guard/guard-core.ts); neither is ever sent as a command.
  'securityiq-uninstall-token-v1',
  'securityiq-offline-code-key-v1',
  // Decision 17 item 6 (ZTA-BROKER.md): the broker document each access broker
  // receives and the configuration each app connector receives
  // (access/zta-wire.ts, Go internal/ztawire).
  'securityiq-access-broker-v1',
  'securityiq-access-connector-v1',
] as const;

export function hasSigningDomain(data: Buffer): boolean {
  return SIGNING_DOMAINS.some((d) => {
    const prefix = Buffer.from(`${Buffer.byteLength(d)}:${d}\n`, 'utf8');
    return data.length > prefix.length && data.subarray(0, prefix.length).equals(prefix);
  });
}

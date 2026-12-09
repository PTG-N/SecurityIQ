/**
 * The command as the agent receives it (proto JSON mapping, docs/agent/WIRE.md),
 * and the signing step every issued command goes through. Dependency-free so
 * the Go interop check (__selfcheck__/interop.ts) exercises the same code the
 * service uses.
 */
import { commandSigningBytes } from './canonical';

/** RFC 3339 UTC without milliseconds, as Go's time.Time JSON round-trips it. */
export function rfc3339(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export interface WireCommand {
  id: string;
  type: string;
  device_id: string;
  params: Record<string, string>;
  approval_ref: string;
  issued_at: string;
  expires_at: string;
  signature: string;
}

/** The stored fields a wire command is built from (AgentCommand has them all). */
export interface StoredCommandFields {
  id: string;
  type: string;
  deviceId: string;
  params: Record<string, string> | null;
  approvalRef: string | null;
  issuedAt: Date | string;
  expiresAt: Date | string;
  signature: string;
}

export function toWireCommand(c: StoredCommandFields): WireCommand {
  return {
    id: c.id,
    type: c.type,
    device_id: c.deviceId,
    params: c.params ?? {},
    approval_ref: c.approvalRef ?? '',
    issued_at: rfc3339(new Date(c.issuedAt)),
    expires_at: rfc3339(new Date(c.expiresAt)),
    signature: c.signature,
  };
}

/** Sign a command: whole Unix seconds, canonical bytes, base64 signature (Ed25519 or ES256 r||s). */
export async function signCommand(
  sign: (data: Buffer) => Promise<Buffer>,
  c: { id: string; type: string; deviceId: string; approvalRef: string; params: Record<string, string>; issuedAtSec: number; lifetimeSeconds: number },
): Promise<StoredCommandFields & { issuedAt: Date; expiresAt: Date }> {
  const expiresAtSec = c.issuedAtSec + c.lifetimeSeconds;
  const bytes = commandSigningBytes({
    id: c.id, type: c.type, device_id: c.deviceId, approval_ref: c.approvalRef,
    issued_at: c.issuedAtSec, expires_at: expiresAtSec, params: c.params,
  });
  return {
    id: c.id, type: c.type, deviceId: c.deviceId, params: c.params, approvalRef: c.approvalRef,
    issuedAt: new Date(c.issuedAtSec * 1000), expiresAt: new Date(expiresAtSec * 1000),
    signature: (await sign(bytes)).toString('base64'),
  };
}

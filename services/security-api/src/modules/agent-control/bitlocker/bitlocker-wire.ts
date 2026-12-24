/**
 * Pure rules of BitLocker escrow on the server (decision 17, SME MGT-02.1;
 * docs/agent/BITLOCKER-RANSOMWARE.md 2). No I/O; covered by
 * bitlocker-wire.spec.ts.
 */
import type { Sealed, Binding } from './escrow-crypto';

export class BitLockerInputError extends Error {}

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);
export const VOLUME_RE = /^[A-Z]:$/;
export const PROTECTOR_RE = /^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$/;
export const DEVICE_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const KEY_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const TICKET_RE = /^[A-Za-z0-9._#-]{1,64}$/;
const B64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

/** Limits (BITLOCKER-RANSOMWARE.md 2.5). */
export const REQUESTS_PER_USER_PER_DAY = 5;
export const REQUESTS_PER_DEVICE_PER_DAY = 3;
export const REVEAL_WINDOW_MINUTES = 30;
export const STATUS_STALE_DAYS = 7;

function b64(v: unknown, name: string, min: number, max: number): Buffer {
  if (typeof v !== 'string' || !B64_RE.test(v)) throw new BitLockerInputError(`${name} must be base64`);
  const b = Buffer.from(v, 'base64');
  if (b.length < min || b.length > max) throw new BitLockerInputError(`${name}: ${min}-${max} bytes`);
  return b;
}

/** The agent's escrow body (proto BitLockerEscrowRequest, JSON). */
export function parseEscrowBody(body: unknown, deviceId: string): { binding: Binding; sealed: Sealed } {
  if (!isObj(body)) throw new BitLockerInputError('body must be an object');
  if (body.device_id !== deviceId) throw new BitLockerInputError('device_id is not the authenticated device');
  const commandId = body.command_id;
  if (typeof commandId !== 'string' || !/^[0-9A-Za-z-]{1,64}$/.test(commandId)) throw new BitLockerInputError('bad command_id');
  if (typeof body.volume !== 'string' || !VOLUME_RE.test(body.volume)) throw new BitLockerInputError('bad volume');
  if (typeof body.protector_id !== 'string' || !PROTECTOR_RE.test(body.protector_id)) throw new BitLockerInputError('bad protector_id');
  if (typeof body.key_id !== 'string' || !KEY_ID_RE.test(body.key_id)) throw new BitLockerInputError('bad key_id');
  return {
    binding: { deviceId, commandId, volume: body.volume, protectorId: body.protector_id, keyId: body.key_id },
    sealed: {
      ephemeralPublicKey: b64(body.ephemeral_public_key, 'ephemeral_public_key', 65, 65),
      nonce: b64(body.nonce, 'nonce', 12, 12),
      ciphertext: b64(body.ciphertext, 'ciphertext', 17, 4096),
    },
  };
}

export interface VolumeStatus {
  volume: string; volume_type: string; protection: string; conversion: string; encryption_percentage: number; encryption_method: string;
  protectors: Array<{ id: string; type: string }>; recovery_password: boolean; tpm: { present: boolean; ready: boolean } | null;
  agent_escrowed: string[]; reported_at: string | null;
}

export function volumeFrom(row: { occurred_at?: unknown; raw?: unknown }): VolumeStatus | null {
  const r = isObj(row.raw) ? row.raw : null;
  if (!r || typeof r.volume !== 'string' || !VOLUME_RE.test(r.volume)) return null;
  const prots = Array.isArray(r.protectors) ? r.protectors.filter(isObj).slice(0, 32)
    .map((p) => ({ id: String(p.id ?? ''), type: String(p.type ?? 'unknown') })).filter((p) => PROTECTOR_RE.test(p.id)) : [];
  return {
    volume: r.volume, volume_type: String(r.volume_type ?? 'unknown'), protection: String(r.protection ?? 'unknown'),
    conversion: String(r.conversion ?? 'unknown'), encryption_percentage: Number(r.encryption_percentage) || 0,
    encryption_method: String(r.encryption_method ?? 'unknown'), protectors: prots, recovery_password: r.recovery_password === true,
    tpm: isObj(r.tpm) ? { present: r.tpm.present === true, ready: r.tpm.ready === true } : null,
    agent_escrowed: Array.isArray(r.escrowed_protector_ids) ? r.escrowed_protector_ids.filter((x: unknown) => typeof x === 'string' && PROTECTOR_RE.test(x)) : [],
    reported_at: row.occurred_at ? new Date(row.occurred_at as string).toISOString() : null,
  };
}

export type ControlState = 'pass' | 'fail' | 'unknown' | 'not_applicable';

export interface Compliance { control: 'MGT-02.1'; state: ControlState; reason: string; disk_encrypted: boolean; key_escrowed: boolean }

/**
 * Control MGT-02.1 "Disk encrypted and recovery key escrowed" for one
 * device (BITLOCKER-RANSOMWARE.md 2.7): the OS volume (or C:) is protected
 * and every recovery password protector it reports has a live escrow row.
 */
export function compliance(platform: string, volumes: VolumeStatus[], escrowedProtectors: Set<string>, now: Date): Compliance {
  const base = { control: 'MGT-02.1' as const, disk_encrypted: false, key_escrowed: false };
  if (platform && platform !== 'windows') return { ...base, state: 'not_applicable', reason: 'BitLocker is Windows only' };
  const os = volumes.find((v) => v.volume_type === 'os') ?? volumes.find((v) => v.volume === 'C:');
  if (!os || !os.reported_at) return { ...base, state: 'unknown', reason: 'no BitLocker report from the agent' };
  if (now.getTime() - Date.parse(os.reported_at) > STATUS_STALE_DAYS * 86_400_000) {
    return { ...base, state: 'unknown', reason: `no BitLocker report in ${STATUS_STALE_DAYS} days` };
  }
  const encrypted = os.protection === 'on';
  const rps = os.protectors.filter((p) => p.type === 'recovery_password').map((p) => p.id);
  const escrowed = rps.length > 0 && rps.every((id) => escrowedProtectors.has(id));
  if (!encrypted) return { ...base, key_escrowed: escrowed, state: 'fail', reason: `${os.volume} is not protected by BitLocker (${os.conversion})` };
  if (!rps.length) return { ...base, disk_encrypted: true, state: 'fail', reason: `${os.volume} has no recovery password protector` };
  if (!escrowed) return { ...base, disk_encrypted: true, state: 'fail', reason: `the recovery password of ${os.volume} is not escrowed` };
  return { ...base, disk_encrypted: true, key_escrowed: true, state: 'pass', reason: `${os.volume} encrypted (${os.encryption_method}); recovery key escrowed` };
}

/** Devices that need an automatic escrow: a recovery password the server does not hold. */
export function needsEscrow(volumes: VolumeStatus[], escrowedProtectors: Set<string>): string[] {
  const out: string[] = [];
  for (const v of volumes) {
    if (v.volume_type !== 'os' && v.volume_type !== 'fixed') continue;
    if (v.protectors.some((p) => p.type === 'recovery_password' && !escrowedProtectors.has(p.id))) out.push(v.volume);
  }
  return out;
}

export interface RequestInput { device_id: string; volume: string; protector_id: string; reason: string; ticket: string | null }

export function parseRequestInput(body: unknown): RequestInput {
  if (!isObj(body)) throw new BitLockerInputError('body must be an object');
  if (typeof body.device_id !== 'string' || !DEVICE_RE.test(body.device_id)) throw new BitLockerInputError('device_id is required');
  const volume = typeof body.volume === 'string' && body.volume ? body.volume.toUpperCase() : 'C:';
  if (!VOLUME_RE.test(volume)) throw new BitLockerInputError('volume must be a drive letter such as C:');
  const protector = typeof body.protector_id === 'string' ? body.protector_id.toUpperCase() : '';
  if (protector && !PROTECTOR_RE.test(protector)) throw new BitLockerInputError('protector_id must be a {GUID}');
  const reason = typeof body.reason === 'string' ? body.reason.trim() : '';
  if (reason.length < 10 || reason.length > 2000) throw new BitLockerInputError('reason: 10-2000 characters (why the key is needed)');
  let ticket: string | null = null;
  if (body.ticket !== undefined && body.ticket !== null && body.ticket !== '') {
    if (typeof body.ticket !== 'string' || !TICKET_RE.test(body.ticket)) throw new BitLockerInputError('ticket: 1-64 of letters, digits and ._#-');
    ticket = body.ticket;
  }
  return { device_id: body.device_id, volume, protector_id: protector, reason, ticket };
}

/** The `bitlocker` section from the admin's switches and the server's escrow key. */
export function bitlockerSection(input: unknown, keyId: string, publicSpkiB64: string): Record<string, unknown> {
  const b = isObj(input) ? input : {};
  for (const k of Object.keys(b)) {
    if (!['enabled', 'allow_add_protector', 'report_interval'].includes(k)) throw new BitLockerInputError(`unknown key ${k}`);
  }
  const out: Record<string, unknown> = { enabled: b.enabled === true };
  if (b.allow_add_protector === true) out.allow_add_protector = true;
  if (b.report_interval !== undefined) {
    if (typeof b.report_interval !== 'string' || !/^([0-9]{1,3}h|[0-9]{2,4}m)$/.test(b.report_interval)) {
      throw new BitLockerInputError('report_interval: a Go duration such as 6h (15m-24h)');
    }
    const n = parseInt(b.report_interval, 10) * (b.report_interval.endsWith('h') ? 60 : 1);
    if (n < 15 || n > 24 * 60) throw new BitLockerInputError('report_interval must be 15m-24h');
    out.report_interval = b.report_interval;
  }
  if (out.enabled) {
    out.escrow_public_key = publicSpkiB64;
    out.escrow_key_id = keyId;
  }
  return out;
}

/** RFC 4180 CSV with spreadsheet formula injection neutralised (RPT-01.2). */
export function csvCell(v: unknown): string {
  let s = v === null || v === undefined ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function complianceCsv(rows: Array<Record<string, unknown>>): string {
  const cols = ['device_id', 'hostname', 'control', 'state', 'reason', 'disk_encrypted', 'key_escrowed', 'reported_at'];
  return [cols.join(','), ...rows.map((r) => cols.map((c) => csvCell(r[c])).join(','))].join('\r\n') + '\r\n';
}

/** Show only the last group of a recovery password (UI hint after the reveal window). */
export function maskPassword(pw: string): string {
  return pw.replace(/^(?:[0-9]{6}-){7}/, '******-******-******-******-******-******-******-');
}

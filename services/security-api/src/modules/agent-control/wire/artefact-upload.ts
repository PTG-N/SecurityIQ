/**
 * Artefact upload rules (docs/agent/WIRE.md "Artefact upload"): the agent
 * uploads a COLLECT_ARTEFACT bundle in 4 MiB chunks bound to the command that
 * produced it, then completes the upload.
 *
 * Pure and dependency-free (Node standard library only), so the Nest
 * service, the specs, the Postgres self-check and the Go interop server all
 * apply exactly these checks.
 */
import { createHash } from 'node:crypto';
import { acceptedDeadline } from './queue';

/** Every chunk except the last is exactly this long. */
export const ARTEFACT_CHUNK_BYTES = 4 * 1024 * 1024;
/** WIRE.md: at most 200 MiB by default. */
export const DEFAULT_ARTEFACT_UPLOAD_MAX_BYTES = 200 * 1024 * 1024;
/** Chunks are accepted until the command's deadline plus this. */
export const ARTEFACT_UPLOAD_GRACE_MS = 15 * 60 * 1000;
/** Incomplete uploads are deleted after this. */
export const INCOMPLETE_UPLOAD_TTL_HOURS = 24;
/** Stored bundles are deleted after this unless configured otherwise. */
export const DEFAULT_ARTEFACT_RETENTION_DAYS = 30;
/** The only bundle format `complete` accepts. */
export const ARTEFACT_BUNDLE_FORMAT = 'securityiq.collect.bundle/v1';
export const ARTEFACT_UPLOAD_COMMAND_TYPE = 'COLLECT_ARTEFACT';
/** The agent completes the command with its summary first, then uploads. */
export const UPLOADABLE_COMMAND_STATUSES: readonly string[] = ['accepted', 'succeeded'];

export const UPLOAD_STATES = ['receiving', 'complete', 'rejected', 'abandoned', 'expired'] as const;
export type UploadState = typeof UPLOAD_STATES[number];

const HEX64 = /^[0-9a-fA-F]{64}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const UINT_RE = /^(0|[1-9][0-9]{0,15})$/;

/** A refusal: the HTTP status the agent gets and a reason (safe to show the device). */
export interface UploadRefusal {
  status: number;
  reason: string;
}

export function isUploadRefusal(v: unknown): v is UploadRefusal {
  return !!v && typeof (v as UploadRefusal).status === 'number' && typeof (v as UploadRefusal).reason === 'string';
}

/** ceil(size / 4 MiB): how many chunks a bundle of `size` bytes has. */
export function chunkCount(size: number): number {
  return Math.ceil(size / ARTEFACT_CHUNK_BYTES);
}

/** The exact length chunk `index` must have for a bundle of `size` bytes. */
export function expectedChunkLength(index: number, size: number): number {
  const n = chunkCount(size);
  if (index < 0 || index >= n) return -1;
  return index < n - 1 ? ARTEFACT_CHUNK_BYTES : size - ARTEFACT_CHUNK_BYTES * (n - 1);
}

export function isCommandId(v: unknown): v is string {
  return typeof v === 'string' && UUID_RE.test(v);
}

/** Chunk index path parameter: a plain decimal from 0. */
export function parseChunkIndex(v: unknown): number | null {
  if (typeof v !== 'string' || !UINT_RE.test(v)) return null;
  const n = Number(v);
  return Number.isSafeInteger(n) ? n : null;
}

export interface ChunkHeaders {
  totalSize: number;
  /** Lower-case hex SHA-256 of the whole bundle. */
  sha256: string;
  /** Lower-case hex SHA-256 of this chunk. */
  chunkSha256: string;
}

function header(h: Record<string, unknown>, name: string): string | undefined {
  const v = h[name] ?? h[name.toLowerCase()];
  if (Array.isArray(v)) return v.length === 1 ? String(v[0]) : undefined;
  return v === undefined ? undefined : String(v);
}

/** X-SecurityIQ-Upload-Total-Size, -Upload-Sha256 and -Chunk-Sha256 (Node lower-cases header names). */
export function parseChunkHeaders(h: Record<string, unknown>): ChunkHeaders | UploadRefusal {
  const size = header(h, 'x-securityiq-upload-total-size')?.trim();
  const sha = header(h, 'x-securityiq-upload-sha256')?.trim();
  const chunkSha = header(h, 'x-securityiq-chunk-sha256')?.trim();
  if (!size || !UINT_RE.test(size) || !Number.isSafeInteger(Number(size)) || Number(size) <= 0) {
    return { status: 400, reason: 'X-SecurityIQ-Upload-Total-Size must be a positive decimal byte count.' };
  }
  if (!sha || !HEX64.test(sha)) return { status: 400, reason: 'X-SecurityIQ-Upload-Sha256 must be a hex SHA-256.' };
  if (!chunkSha || !HEX64.test(chunkSha)) return { status: 400, reason: 'X-SecurityIQ-Chunk-Sha256 must be a hex SHA-256.' };
  return { totalSize: Number(size), sha256: sha.toLowerCase(), chunkSha256: chunkSha.toLowerCase() };
}

/**
 * Checks on one chunk that need no database: the size cap, the chunk count,
 * the exact chunk length and the chunk hash.
 */
export function checkChunk(index: number, h: ChunkHeaders, body: Buffer, maxBytes: number): UploadRefusal | null {
  if (h.totalSize > maxBytes) {
    return { status: 413, reason: `The bundle is larger than the ${maxBytes}-byte upload limit.` };
  }
  const n = chunkCount(h.totalSize);
  if (index >= n) return { status: 400, reason: `Chunk index ${index} is out of range: a ${h.totalSize}-byte bundle has ${n} chunk(s).` };
  const want = expectedChunkLength(index, h.totalSize);
  if (body.length !== want) {
    return { status: 400, reason: `Chunk ${index} must be exactly ${want} bytes, got ${body.length}.` };
  }
  if (sha256Hex(body) !== h.chunkSha256) return { status: 400, reason: `Chunk ${index} does not match X-SecurityIQ-Chunk-Sha256.` };
  return null;
}

export function sha256Hex(b: Buffer): string {
  return createHash('sha256').update(b).digest('hex');
}

/** The command fields the upload checks read. */
export interface UploadCommand {
  id: string;
  deviceId: string;
  type: string;
  status: string;
  issuedAt: Date;
  expiresAt: Date;
  finalDeadlineAt: Date | null;
  result: Record<string, unknown> | null;
  responseActionId: string | null;
}

/**
 * The command's deadline: its final deadline once accepted, otherwise the
 * one acceptance would give it (2 hours after issue for COLLECT_ARTEFACT).
 */
export function commandDeadline(c: UploadCommand): Date {
  return c.finalDeadlineAt ?? acceptedDeadline(c.type, c.issuedAt, c.expiresAt);
}

/** Chunks are accepted until the command's deadline plus 15 minutes. */
export function chunkWindowEnd(c: UploadCommand): Date {
  return new Date(commandDeadline(c).getTime() + ARTEFACT_UPLOAD_GRACE_MS);
}

/**
 * The command belongs to the calling device (the lookup is already tenant
 * scoped), is a COLLECT_ARTEFACT and is accepted or succeeded. With
 * `forChunk`, the chunk window must still be open.
 *
 * A command that is not this device's is "not found", exactly like one that
 * does not exist: a device learns nothing about other devices' commands.
 */
export function checkUploadCommand(
  c: UploadCommand | null, deviceId: string, now: Date, opts: { forChunk?: boolean } = {},
): UploadRefusal | null {
  if (!c || c.deviceId !== deviceId || c.type !== ARTEFACT_UPLOAD_COMMAND_TYPE) {
    return { status: 404, reason: 'No such COLLECT_ARTEFACT command for this device.' };
  }
  if (!UPLOADABLE_COMMAND_STATUSES.includes(c.status)) {
    return { status: 409, reason: `The command is '${c.status}'; uploads need it accepted or succeeded.` };
  }
  if (opts.forChunk && now.getTime() > chunkWindowEnd(c).getTime()) {
    return { status: 410, reason: 'The upload window (command deadline plus 15 minutes) has closed.' };
  }
  return null;
}

/**
 * `sha256` from the command's FINAL result output, when that has arrived
 * (status succeeded and an output carrying it). Null when there is nothing
 * to compare against. A present but malformed value is returned as is, so
 * it can never match.
 */
export function finalResultSha256(c: UploadCommand): string | null {
  if (c.status !== 'succeeded') return null;
  const output = (c.result as { output?: unknown } | null)?.output;
  if (!output || typeof output !== 'object') return null;
  const v = (output as Record<string, unknown>).sha256;
  if (v === undefined || v === null) return null;
  return typeof v === 'string' ? v.trim().toLowerCase() : String(v);
}

export interface CompleteBody {
  chunks: number;
  size: number;
  sha256: string;
  format: string;
}

/** body {"chunks": n, "size": bytes, "sha256": "<hex>", "format": "securityiq.collect.bundle/v1"} */
export function parseCompleteBody(raw: unknown): CompleteBody | UploadRefusal {
  const b = raw as Record<string, unknown> | null;
  if (!b || typeof b !== 'object' || Array.isArray(b)) return { status: 400, reason: 'The body must be a JSON object.' };
  const { chunks, size, sha256, format } = b;
  if (typeof size !== 'number' || !Number.isSafeInteger(size) || size <= 0) return { status: 400, reason: 'size must be a positive integer.' };
  if (typeof chunks !== 'number' || !Number.isSafeInteger(chunks) || chunks <= 0) return { status: 400, reason: 'chunks must be a positive integer.' };
  if (typeof sha256 !== 'string' || !HEX64.test(sha256)) return { status: 400, reason: 'sha256 must be a hex SHA-256.' };
  if (format !== ARTEFACT_BUNDLE_FORMAT) return { status: 400, reason: `format must be '${ARTEFACT_BUNDLE_FORMAT}'.` };
  if (chunks !== chunkCount(size)) return { status: 400, reason: `A ${size}-byte bundle has ${chunkCount(size)} chunk(s), not ${chunks}.` };
  return { chunks, size, sha256: sha256.toLowerCase(), format };
}

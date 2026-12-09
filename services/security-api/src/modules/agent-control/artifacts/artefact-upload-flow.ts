/**
 * The three agent-facing artefact upload operations (docs/agent/WIRE.md
 * "Artefact upload"), over a repository (the database, tenant already bound)
 * and an ArtefactUploadStore.
 *
 * Dependency-free: AgentArtefactUploadService runs these inside a tenant
 * transaction with a SQL repository (wire/artefact-upload-sql.ts); the Go
 * interop server runs them with an in-memory one.
 *
 * Every operation RETURNS its outcome (`{status, body}`), refusals included,
 * instead of throwing: a rejection that must be recorded (state + audit)
 * is committed with the transaction, and the caller turns a non-200 into the
 * HTTP error afterwards. Work that must happen only once the transaction has
 * committed (deleting chunks) or only if it fails (deleting an assembled
 * bundle) goes into `hooks`.
 */
import { randomUUID } from 'node:crypto';
import type { ArtefactUploadStore } from './artefact-upload-store';
import {
  ARTEFACT_BUNDLE_FORMAT, checkChunk, checkUploadCommand, chunkCount,
  finalResultSha256, isCommandId, isUploadRefusal, parseChunkHeaders, parseChunkIndex, parseCompleteBody,
} from '../wire/artefact-upload';
import type { UploadCommand, UploadRefusal, UploadState } from '../wire/artefact-upload';

export interface UploadRow {
  id: string;
  commandId: string;
  deviceId: string;
  artefactId: string | null;
  sha256: string;
  size: number;
  chunks: number;
  format: string | null;
  state: UploadState;
  storageKey: string | null;
  storedAt: Date | null;
  expiresAt: Date | null;
}

export interface UploadAudit {
  action: string;
  targetType: string;
  targetId: string;
  payload: Record<string, unknown>;
}

/** Database access for one tenant, inside one transaction. */
export interface ArtefactUploadRepo {
  command(commandId: string): Promise<UploadCommand | null>;
  /** The upload for a command; `lock` takes a row lock until the transaction ends. */
  upload(commandId: string, lock: boolean): Promise<UploadRow | null>;
  /** Insert the upload if the command has none; either way return the command's upload. */
  claim(input: { deviceId: string; commandId: string; sha256: string; size: number; chunks: number }): Promise<UploadRow>;
  /** receiving → complete; null if the row was not receiving. */
  complete(uploadId: string, input: { artefactId: string; format: string; storageKey: string; retentionDays: number }):
    Promise<{ storedAt: Date; expiresAt: Date } | null>;
  /** receiving → rejected. */
  reject(uploadId: string, detail: string): Promise<void>;
  audit(entry: UploadAudit): Promise<void>;
}

export interface UploadStatusBody {
  next: number;
  size: number;
  sha256: string;
  complete: boolean;
}

export interface UploadDevice {
  tenantId: string;
  deviceId: string;
}

export interface UploadOptions {
  /** Upload size cap in bytes (AGENT_ARTEFACT_UPLOAD_MAX_BYTES). */
  maxBytes: number;
  retentionDays: number;
  now?: () => Date;
}

export interface UploadHooks {
  afterCommit: Array<() => Promise<void>>;
  afterRollback: Array<() => Promise<void>>;
}

export function newHooks(): UploadHooks {
  return { afterCommit: [], afterRollback: [] };
}

export type UploadOutcome<T> = { status: 200; body: T } | { status: number; body: { reason: string } };

const refuse = (r: UploadRefusal): UploadOutcome<never> => ({ status: r.status, body: { reason: r.reason } });
const notConfigured = (): UploadOutcome<never> => refuse({ status: 503, reason: 'Artefact uploads are not configured on this server.' });

/** POST artefact-uploads/{command_id}/chunks/{index} */
export async function receiveChunk(
  repo: ArtefactUploadRepo, store: ArtefactUploadStore, device: UploadDevice,
  input: { commandId: string; index: string; headers: Record<string, unknown>; body: Buffer },
  opts: UploadOptions,
): Promise<UploadOutcome<{ received: number; next: number }>> {
  if (!isCommandId(input.commandId)) return refuse({ status: 404, reason: 'No such COLLECT_ARTEFACT command for this device.' });
  const index = parseChunkIndex(input.index);
  if (index === null) return refuse({ status: 400, reason: 'The chunk index must be a decimal integer from 0.' });
  if (!store.configured) return notConfigured();
  const headers = parseChunkHeaders(input.headers);
  if (isUploadRefusal(headers)) return refuse(headers);
  const bad = checkChunk(index, headers, input.body, opts.maxBytes);
  if (bad) return refuse(bad);

  const command = await repo.command(input.commandId);
  const notOk = checkUploadCommand(command, device.deviceId, (opts.now ?? (() => new Date()))(), { forChunk: true });
  if (notOk) return refuse(notOk);

  const row = await repo.claim({
    deviceId: device.deviceId, commandId: input.commandId, sha256: headers.sha256,
    size: headers.totalSize, chunks: chunkCount(headers.totalSize),
  });
  if (row.size !== headers.totalSize || row.sha256 !== headers.sha256) {
    return refuse({ status: 409, reason: 'This command already has an upload of another size or SHA-256 (one upload per command).' });
  }
  if (row.state !== 'receiving') return refuse({ status: 409, reason: `The upload for this command is ${row.state}.` });

  const put = await store.putChunk(device.tenantId, input.commandId, index, input.body);
  if (put === 'conflict') return refuse({ status: 409, reason: `Chunk ${index} already holds different bytes.` });
  return { status: 200, body: { received: index, next: index + 1 } };
}

/**
 * GET artefact-uploads/{command_id} →
 * {"next": n, "size": bytes, "sha256": "<hex>", "complete": bool}; `size`
 * and `sha256` are what the first chunk declared. 404 when there is no
 * upload yet. A complete upload answers next = its chunk count.
 */
export async function uploadStatus(
  repo: ArtefactUploadRepo, store: ArtefactUploadStore, device: UploadDevice, commandId: string,
): Promise<UploadOutcome<UploadStatusBody>> {
  if (!isCommandId(commandId)) return refuse({ status: 404, reason: 'No such COLLECT_ARTEFACT command for this device.' });
  const command = await repo.command(commandId);
  // Ownership and type only: a status query is harmless after the window.
  if (!command || command.deviceId !== device.deviceId || command.type !== 'COLLECT_ARTEFACT') {
    return refuse({ status: 404, reason: 'No such COLLECT_ARTEFACT command for this device.' });
  }
  const row = await repo.upload(commandId, false);
  if (!row) return refuse({ status: 404, reason: 'No upload yet.' });
  const body = (next: number, complete: boolean): UploadOutcome<UploadStatusBody> =>
    ({ status: 200, body: { next, size: row.size, sha256: row.sha256, complete } });
  if (row.state === 'complete') return body(row.chunks, true);
  if (row.state !== 'receiving') return refuse({ status: 409, reason: `The upload for this command is ${row.state}.` });
  if (!store.configured) return notConfigured();
  return body(await store.nextMissing(device.tenantId, commandId, row.chunks), false);
}

/** POST artefact-uploads/{command_id}/complete */
export async function completeUpload(
  repo: ArtefactUploadRepo, store: ArtefactUploadStore, device: UploadDevice, commandId: string, rawBody: unknown,
  opts: UploadOptions, hooks: UploadHooks,
): Promise<UploadOutcome<{ artefact_ref: string }>> {
  if (!isCommandId(commandId)) return refuse({ status: 404, reason: 'No such COLLECT_ARTEFACT command for this device.' });
  const body = parseCompleteBody(rawBody);
  if (isUploadRefusal(body)) return refuse(body);
  if (!store.configured) return notConfigured();

  const command = await repo.command(commandId);
  // The chunk window bounds chunks only: a complete for chunks that all
  // arrived in time is accepted until the incomplete-upload sweep.
  const notOk = checkUploadCommand(command, device.deviceId, (opts.now ?? (() => new Date()))());
  if (notOk) return refuse(notOk);
  const cmd = command as UploadCommand;

  const row = await repo.upload(commandId, true);
  if (!row) return refuse({ status: 404, reason: 'No upload yet.' });
  if (row.state === 'complete') {
    // Idempotent: the agent lost the answer and asks again.
    if (row.size === body.size && row.sha256 === body.sha256 && row.artefactId) return { status: 200, body: { artefact_ref: row.artefactId } };
    return refuse({ status: 409, reason: 'This command\'s upload is already complete with another size or SHA-256.' });
  }
  if (row.state !== 'receiving') return refuse({ status: 409, reason: `The upload for this command is ${row.state}.` });

  const rejected = async (reason: string, extra: Record<string, unknown> = {}, record = true): Promise<UploadOutcome<never>> => {
    if (record) {
      await repo.reject(row.id, reason);
      hooks.afterCommit.push(() => store.discardChunks(device.tenantId, commandId));
    }
    await repo.audit({
      action: 'agent.artefact_upload_rejected', targetType: 'agent_command', targetId: commandId,
      payload: { deviceId: device.deviceId, reason, declared: { size: row.size, sha256: row.sha256 }, final: record, ...extra },
    });
    return refuse({ status: 409, reason });
  };

  // The limit may have been lowered (tenant setting) since the first chunk:
  // refuse to assemble rather than fail in storage on every retry.
  if (row.size > opts.maxBytes) {
    return rejected(`The upload is larger than this tenant's ${opts.maxBytes}-byte artefact upload limit.`);
  }
  // Size and SHA-256 must match the chunk headers. Not recorded as a
  // rejection: nothing was assembled, and the upload itself may be fine.
  if (body.size !== row.size || body.sha256 !== row.sha256) {
    return rejected('The size or SHA-256 in complete does not match the upload headers.', { complete: { size: body.size, sha256: body.sha256 } }, false);
  }
  // ...and the sha256 in the command's final result output, when it has arrived.
  const reported = finalResultSha256(cmd);
  if (reported !== null && reported !== row.sha256) {
    return rejected('The bundle SHA-256 does not match the sha256 in the command\'s final result.', { reported });
  }
  const next = await store.nextMissing(device.tenantId, commandId, row.chunks);
  if (next < row.chunks) return refuse({ status: 409, reason: `Chunk ${next} has not been received.` });

  const artefactId = randomUUID();
  // A storage failure here throws (500, transaction rolled back): the
  // chunks stay and the agent can call complete again.
  const assembled = await store.assemble(device.tenantId, commandId, row.chunks, artefactId, opts.maxBytes);
  const storageKey = assembled.storageKey;
  hooks.afterRollback.push(() => store.deleteBundle(device.tenantId, storageKey));
  if (assembled.size !== row.size || assembled.sha256 !== row.sha256) {
    await store.deleteBundle(device.tenantId, storageKey);
    return rejected('The assembled bundle does not match the declared size and SHA-256.', { assembled: { size: assembled.size, sha256: assembled.sha256 } });
  }

  const done = await repo.complete(row.id, { artefactId, format: ARTEFACT_BUNDLE_FORMAT, storageKey, retentionDays: opts.retentionDays });
  if (!done) {
    await store.deleteBundle(device.tenantId, storageKey);
    return refuse({ status: 409, reason: 'The upload changed state while completing; ask again.' });
  }
  await repo.audit({
    action: 'agent.artefact_uploaded', targetType: 'agent_artefact', targetId: artefactId,
    payload: {
      deviceId: device.deviceId, commandId, artefactId, sha256: row.sha256, size: row.size, chunks: row.chunks,
      format: ARTEFACT_BUNDLE_FORMAT, storedAt: done.storedAt.toISOString(), expiresAt: done.expiresAt.toISOString(),
      responseActionId: cmd.responseActionId, matchedFinalResult: reported !== null,
    },
  });
  hooks.afterCommit.push(() => store.discardChunks(device.tenantId, commandId));
  return { status: 200, body: { artefact_ref: artefactId } };
}

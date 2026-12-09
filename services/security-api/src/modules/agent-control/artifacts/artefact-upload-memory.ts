/**
 * In-memory ArtefactUploadRepo for the specs and the Go interop server
 * (__selfcheck__/interop.ts). Same semantics as the SQL repository: one
 * upload per command, conditional state moves, audit records kept in order.
 * Never used by the running service.
 */
import { randomUUID } from 'node:crypto';
import type { ArtefactUploadRepo, UploadAudit, UploadRow } from './artefact-upload-flow';
import type { UploadCommand } from '../wire/artefact-upload';

export class MemoryUploadTenant {
  readonly commands = new Map<string, UploadCommand>();
  readonly uploads = new Map<string, UploadRow & { detail?: string }>();
  readonly audits: UploadAudit[] = [];
  now: () => Date = () => new Date();

  repo(): ArtefactUploadRepo {
    return {
      command: async (id) => this.commands.get(id) ?? null,
      upload: async (id) => this.uploads.get(id) ?? null,
      claim: async (i) => {
        const have = this.uploads.get(i.commandId);
        if (have) return have;
        const row: UploadRow = {
          id: randomUUID(), commandId: i.commandId, deviceId: i.deviceId, artefactId: null, sha256: i.sha256, size: i.size,
          chunks: i.chunks, format: null, state: 'receiving', storageKey: null, storedAt: null, expiresAt: null,
        };
        this.uploads.set(i.commandId, row);
        return row;
      },
      complete: async (uploadId, i) => {
        const row = [...this.uploads.values()].find((r) => r.id === uploadId);
        if (!row || row.state !== 'receiving') return null;
        const storedAt = this.now();
        const expiresAt = new Date(storedAt.getTime() + i.retentionDays * 86_400_000);
        Object.assign(row, { state: 'complete', artefactId: i.artefactId, format: i.format, storageKey: i.storageKey, storedAt, expiresAt });
        return { storedAt, expiresAt };
      },
      reject: async (uploadId, detail) => {
        const row = [...this.uploads.values()].find((r) => r.id === uploadId);
        if (row && row.state === 'receiving') Object.assign(row, { state: 'rejected', detail });
      },
      audit: async (e) => { this.audits.push(e); },
    };
  }
}

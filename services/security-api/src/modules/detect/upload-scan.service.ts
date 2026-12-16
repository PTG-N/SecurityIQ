import { BadRequestException, Inject, Injectable, NotFoundException, Optional } from '@nestjs/common';
import { execFile } from 'child_process';
import { createHash } from 'crypto';
import { accessSync, constants as fsc } from 'fs';
import { mkdtemp, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { ArtifactStore } from '../agent-control/artifacts/artifact-store';
import type { ArtifactKind } from '../agent-control/artifacts/artifact-ref';
import { intParam, newKey, parseJson } from './detect-common';

export const UPLOAD_MAX_FILES = 8;
export const UPLOAD_MAX_FILE_BYTES = 4 * 1024 * 1024;
export const UPLOAD_BODY_LIMIT_BYTES = 8 * 1024 * 1024;
const SCAN_TIMEOUT_MS = 60_000;
const NAME_RE = /^[^\u0000-\u001f/\\]{1,255}$/;
const SET_KINDS: { kind: ArtifactKind; flag: string }[] = [
  { kind: 'ARTIFACT_KIND_HASH_SET', flag: '-hash-set' },
  { kind: 'ARTIFACT_KIND_YARA_SET', flag: '-yara-set' },
];

/** Where siq-filescan is (API image: /usr/local/bin). SIQ_FILESCAN_BIN overrides. */
export function filescanPath(env: Record<string, string | undefined> = process.env): string {
  return env.SIQ_FILESCAN_BIN || '/usr/local/bin/siq-filescan';
}

export function filescanAvailable(path = filescanPath()): boolean {
  try { accessSync(path, fsc.X_OK); return true; } catch { return false; }
}

export interface UploadFile { name: string; bytes: Buffer }

/** Decode and bound the uploaded files. Throws 400 on anything outside the limits. */
export function parseUploads(body: any): UploadFile[] {
  const files = Array.isArray(body?.files) ? body.files : null;
  if (!files || !files.length || files.length > UPLOAD_MAX_FILES) throw new BadRequestException(`files: 1-${UPLOAD_MAX_FILES} files.`);
  return files.map((f: any, i: number) => {
    const name = typeof f?.name === 'string' ? f.name.trim() : '';
    if (!NAME_RE.test(name)) throw new BadRequestException(`files[${i}].name: 1-255 characters, no path separators or control characters.`);
    const b64 = typeof f?.contentBase64 === 'string' ? f.contentBase64 : '';
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) throw new BadRequestException(`files[${i}].contentBase64 is not base64.`);
    const bytes = Buffer.from(b64, 'base64');
    if (bytes.length > UPLOAD_MAX_FILE_BYTES) throw new BadRequestException(`files[${i}] is larger than ${UPLOAD_MAX_FILE_BYTES} bytes.`);
    return { name, bytes };
  });
}

export const FILESCAN_RUNNER = 'DETECT_FILESCAN_RUNNER';
export type Runner = (bin: string, args: string[]) => Promise<{ code: number; stdout: string }>;

const defaultRunner: Runner = (bin, args) => new Promise((resolve) => {
  // execFile: no shell; fixed flags; files are paths in our own temp dir.
  execFile(bin, args, { timeout: SCAN_TIMEOUT_MS, maxBuffer: 4 * 1024 * 1024, windowsHide: true }, (err, stdout) => {
    resolve({ code: err ? (typeof (err as any).code === 'number' ? (err as any).code : 1) : 0, stdout: String(stdout ?? '') });
  });
});

/**
 * Scans uploaded files on the server with siq-filescan: the agent's own
 * prevent engine, against the signed hash and YARA sets this tenant pushes
 * to its agents. No open-source scanner. A run without the binary or
 * without a published set is stored as `unavailable` with the reason, never
 * reported clean.
 */
@Injectable()
export class UploadScanService {
  constructor(
    private readonly audit: AuditService,
    @Optional() private readonly artifacts?: ArtifactStore,
    @Optional() @Inject(FILESCAN_RUNNER) private readonly runner: Runner = defaultRunner,
  ) {}

  /** The current signed sets this tenant publishes (newest release, platform any). */
  async currentSets(m: EntityManager, tenantId: string) {
    const rows = await m.query(
      `SELECT DISTINCT ON (kind) kind, version, published_at FROM agent_artifact_release
        WHERE tenant_id = $1 AND kind IN ('ARTIFACT_KIND_HASH_SET', 'ARTIFACT_KIND_YARA_SET') AND platform = 'any' AND arch = 'any'
        ORDER BY kind, version_key DESC`, [tenantId]);
    return (rows ?? []).map((r: any) => ({ kind: r.kind as ArtifactKind, version: String(r.version), publishedAt: r.published_at }));
  }

  async status(m: EntityManager, tenantId: string) {
    const sets = await this.currentSets(m, tenantId);
    const binary = filescanAvailable();
    const [agents] = (await m.query(
      `SELECT COUNT(*) FILTER (WHERE a.status = 'active')::int AS enrolled,
              COUNT(*) FILTER (WHERE a.status = 'active' AND EXISTS (
                SELECT 1 FROM jsonb_array_elements(coalesce(h.module_health, '[]'::jsonb)) x
                 WHERE x ->> 'module' = 'prevent' AND x ->> 'state' = 'healthy'))::int AS prevent_healthy
         FROM device_agent a LEFT JOIN agent_heartbeat h ON h.tenant_id = a.tenant_id AND h.device_id = a.device_id
        WHERE a.tenant_id = $1`, [tenantId])) ?? [{}];
    const reason = !binary ? 'the SecurityIQ file scanner (siq-filescan) is not installed on this API host'
      : !this.artifacts ? 'no artefact store is configured'
        : !sets.length ? 'no signed hash set or YARA set has been published for this tenant' : null;
    return {
      serverScanner: {
        available: reason === null, reason,
        engine: 'SecurityIQ prevent engine (siq-filescan): signed hash sets and YARA-subset rules',
        binary: filescanPath(), ruleSets: sets,
      },
      agentScanners: { devicesEnrolled: Number(agents?.enrolled ?? 0), preventHealthy: Number(agents?.prevent_healthy ?? 0) },
    };
  }

  async scanUploads(m: EntityManager, tenantId: string, actor: string, body: any) {
    const files = parseUploads(body);
    const runKey = newKey('MSCAN');
    const base = files.map((f) => ({ name: f.name, size: f.bytes.length, sha256: createHash('sha256').update(f.bytes).digest('hex') }));
    const st = await this.status(m, tenantId);
    let status: 'completed' | 'unavailable' | 'failed' = 'unavailable';
    let reason: string | null = st.serverScanner.reason;
    let versions: string[] = [];
    let results: any[] = base.map((b) => ({ ...b, verdict: 'not_scanned', findings: [] }));
    if (!reason) {
      const out = await this.run(tenantId, files, st.serverScanner.ruleSets);
      status = out.status; reason = out.reason; versions = out.versions;
      if (out.results) {
        results = base.map((b, i) => {
          const r = out.results![i] ?? {};
          return {
            ...b, verdict: String(r.verdict ?? 'error'), severity: r.severity ?? null, reason: r.reason ?? null,
            findings: (Array.isArray(r.findings) ? r.findings : []).slice(0, 20).map((f: any) => ({
              source: f.source, rule: f.rule, severity: f.severity, description: f.description ?? null,
              mitreTechnique: f.mitre_technique ?? null, member: f.member ?? null,
            })),
            contentTruncated: r.content_truncated === true,
          };
        });
      }
    }
    await m.query(
      `INSERT INTO detect_upload_scan (tenant_id, run_key, status, reason, versions, files, requested_by)
       VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)`, [tenantId, runKey, status, reason, versions, JSON.stringify(results), actor]);
    await this.audit.append(m, { tenantId, actor, action: 'detect.upload_scan', targetType: 'detect_upload_scan', targetId: runKey,
      payload: { status, files: base, verdicts: results.map((r) => r.verdict) } });
    return this.get(m, tenantId, runKey);
  }

  private async run(tenantId: string, files: UploadFile[], sets: { kind: ArtifactKind; version: string }[]) {
    const dir = await mkdtemp(join(tmpdir(), 'siq-upload-'));
    try {
      const args: string[] = [];
      for (const s of sets) {
        const flag = SET_KINDS.find((k) => k.kind === s.kind)?.flag;
        const bytes = flag ? await this.artifacts!.get({ kind: s.kind, version: s.version, platform: 'any', arch: 'any', tenant: tenantId }) : null;
        if (!flag || !bytes) continue;
        const p = join(dir, `${s.kind}.json`);
        await writeFile(p, bytes, { mode: 0o600 });
        args.push(flag, p);
      }
      if (!args.length) return { status: 'unavailable' as const, reason: 'the published rule sets could not be read from the artefact store', versions: [] };
      const paths: string[] = [];
      for (let i = 0; i < files.length; i++) {
        const p = join(dir, `upload-${i}.bin`); // never the uploaded name: no path from the caller touches disk
        await writeFile(p, files[i].bytes, { mode: 0o600 });
        paths.push(p);
      }
      const { code, stdout } = await this.runner(filescanPath(), [...args, '-max-file-mb', '4', '--', ...paths]);
      const out = parseJson<any>(stdout.trim());
      if (code !== 0 || !out || !Array.isArray(out.results)) {
        return { status: 'failed' as const, reason: `file scanner failed: ${String(out?.error ?? `exit ${code}`).slice(0, 300)}`, versions: [] };
      }
      return { status: 'completed' as const, reason: null, versions: (out.versions ?? []).map(String), results: out.results as any[] };
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  async list(m: EntityManager, tenantId: string, limit?: string) {
    const rows = await m.query(
      `SELECT run_key, status, reason, versions, files, requested_by, created_at FROM detect_upload_scan
        WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2`, [tenantId, intParam(limit, 50, 1, 200)]);
    return (rows ?? []).map(toRun);
  }

  async get(m: EntityManager, tenantId: string, runKey: string) {
    const [r] = (await m.query(
      `SELECT run_key, status, reason, versions, files, requested_by, created_at FROM detect_upload_scan
        WHERE tenant_id = $1 AND run_key = $2`, [tenantId, runKey])) ?? [];
    if (!r) throw new NotFoundException(`No malware scan run ${runKey}.`);
    return toRun(r);
  }
}

function toRun(r: any) {
  const files = parseJson<any[]>(r.files) ?? [];
  const count = (v: string) => files.filter((f) => f.verdict === v).length;
  return {
    runKey: r.run_key, origin: 'server_upload', status: r.status, reason: r.reason, ruleSetVersions: r.versions ?? [],
    requestedBy: r.requested_by, requestedAt: r.created_at,
    summary: { files: files.length, malicious: count('malicious'), suspicious: count('suspicious'), clean: count('clean'),
      incomplete: count('incomplete'), notScanned: count('not_scanned') + count('error') + count('skipped') },
    files,
  };
}

import { Inject, Injectable, Logger, OnApplicationBootstrap, Optional } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { constants as fsConstants, promises as fs } from 'node:fs';
import { DataSource } from 'typeorm';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from './agent-control.config';
import { azureBlobClient } from './artifacts/storage-backend';
import { CommandKeyService } from './keys/command-key.service';
import { DeviceCaService } from './keys/device-ca.service';
import {
  MIGRATION_MARKERS_SQL, READINESS_CHECKS, ReadinessProblem, ReadinessReport, buildReport, configProblems, migrationProblems,
} from './wire/readiness';

/** Lists at most one blob under a prefix; stands in for the Azure client in specs. */
export type BlobLister = (container: string) => Promise<unknown>;

const PROBE_TIMEOUT_MS = 10_000;

function withTimeout<T>(p: Promise<T>, what: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    p.finally(() => timer && clearTimeout(timer)),
    new Promise<T>((_, reject) => { timer = setTimeout(() => reject(new Error(`${what} timed out after ${PROBE_TIMEOUT_MS / 1000}s`)), PROBE_TIMEOUT_MS); }),
  ]);
}

function reason(err: unknown): string {
  return String((err as Error)?.message ?? err).replace(/\s+/g, ' ').slice(0, 300);
}

/**
 * Pilot readiness (docs/agent/DEPLOY-SERVER.md "Readiness"): configuration
 * rules, storage reachability, applied migrations and, for an operator's
 * tenant, whether its command key and device CA can actually be used.
 * Returns problems; never throws. Logged once at start-up.
 */
@Injectable()
export class AgentReadinessService implements OnApplicationBootstrap {
  private readonly logger = new Logger('agent-readiness');
  /** Overridable in specs; defaults to the configured Azure Blob client. */
  blobLister: BlobLister;
  /** The environment the rules read (process.env; replaced in specs). */
  env: Record<string, string | undefined> = process.env;

  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    @Inject(AGENT_CONTROL_CONFIG) private readonly config: AgentControlConfig,
    @Optional() private readonly keys?: CommandKeyService,
    @Optional() private readonly ca?: DeviceCaService,
  ) {
    this.blobLister = (container) => azureBlobClient(this.config, container).list(`${this.config.azureBlob.prefix}readiness-probe/`, 1);
  }

  /** Every check; `tenantId` adds the key and CA probes for that tenant. */
  async check(tenantId?: string, now = new Date()): Promise<ReadinessReport> {
    const problems: ReadinessProblem[] = [...configProblems(this.config, this.env)];
    problems.push(...await this.storageProblems());
    problems.push(...await this.schemaProblems());
    const ran: string[] = READINESS_CHECKS.filter((c) => c !== 'tenant_keys');
    if (tenantId) {
      problems.push(...await this.tenantKeyProblems(tenantId));
      ran.push('tenant_keys');
    }
    return buildReport(problems, ran, now);
  }

  async storageProblems(): Promise<ReadinessProblem[]> {
    const out: ReadinessProblem[] = [];
    if (this.config.storageBackend === 'azure-blob') {
      const b = this.config.azureBlob;
      if (!b.accountUrl) return out; // reported by configProblems
      for (const container of [b.artifactContainer, b.uploadContainer]) {
        try {
          await withTimeout(Promise.resolve(this.blobLister(container)), `listing container ${container}`);
        } catch (err) {
          out.push({ check: 'storage_reachable', severity: 'error',
            detail: `Azure Blob container '${container}' is not reachable with the API's identity: ${reason(err)}` });
        }
      }
      return out;
    }
    const dirs: Array<[string, string, 'error' | 'warning']> = [
      ['AGENT_ARTIFACT_DIR', this.config.artifactDir, 'error'],
      ['AGENT_ARTEFACT_UPLOAD_DIR', this.config.artefactUploadDir, 'warning'],
    ];
    for (const [key, dir, severity] of dirs) {
      if (!dir) continue; // reported by configProblems
      try {
        const st = await fs.stat(dir);
        if (!st.isDirectory()) throw new Error('not a directory');
        await fs.access(dir, fsConstants.R_OK | fsConstants.W_OK);
      } catch (err) {
        out.push({ check: 'storage_reachable', severity, detail: `${key} (${dir}) is not a readable and writable directory: ${reason(err)}` });
      }
    }
    return out;
  }

  async schemaProblems(): Promise<ReadinessProblem[]> {
    try {
      const rows = await withTimeout(this.dataSource.query(MIGRATION_MARKERS_SQL), 'the migration check');
      return migrationProblems(rows);
    } catch (err) {
      return [{ check: 'migrations', severity: 'error', detail: `Could not check the schema: ${reason(err)}` }];
    }
  }

  async tenantKeyProblems(tenantId: string): Promise<ReadinessProblem[]> {
    const out: ReadinessProblem[] = [];
    if (!this.keys) {
      out.push({ check: 'tenant_keys', severity: 'error', detail: 'The command-key service is not available.' });
    } else {
      try {
        const signer = await withTimeout(this.keys.signerFor(tenantId), 'reading the command key');
        if (!signer.publicKeyBytes()?.length) throw new Error('no public key');
      } catch (err) {
        out.push({ check: 'tenant_keys', severity: 'error', detail: `This tenant's command key cannot be used: ${reason(err)}` });
      }
    }
    if (!this.ca) {
      out.push({ check: 'tenant_keys', severity: 'error', detail: 'The device CA service is not available.' });
    } else {
      try {
        const ca = await withTimeout(this.ca.caFor(tenantId), 'reading the device CA');
        if (!ca) throw new Error('no device CA is configured for this tenant');
      } catch (err) {
        out.push({ check: 'tenant_keys', severity: 'error', detail: `This tenant's device CA cannot issue certificates: ${reason(err)}` });
      }
    }
    return out;
  }

  /** Logged once at start-up, without the tenant probes. Never blocks or fails start-up. */
  onApplicationBootstrap(): void {
    void this.check().then((r) => {
      if (r.ready && !r.problems.length) {
        this.logger.log('agent-control readiness: no problems');
        return;
      }
      for (const p of r.problems) {
        const line = `agent-control readiness ${p.severity} [${p.check}]: ${p.detail}`;
        if (p.severity === 'error') this.logger.error(line); else this.logger.warn(line);
      }
      this.logger.warn(`agent-control readiness: ${r.ready ? 'ready with warnings' : 'NOT READY for the pilot'} (GET /api/v1/agent-control/admin/readiness)`);
    }).catch((err) => this.logger.error(`agent-control readiness check failed: ${reason(err)}`));
  }
}

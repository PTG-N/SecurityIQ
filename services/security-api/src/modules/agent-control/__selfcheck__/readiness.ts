/**
 * Pilot readiness from the command line, before the API starts
 * (docs/agent/DEPLOY-SERVER.md "Readiness"). Same rules as
 * GET /api/v1/agent-control/admin/readiness, without node_modules:
 *
 *   # from the repository root, with the API's environment loaded
 *   node --experimental-strip-types --no-warnings \
 *     --import ./services/security-api/src/modules/agent-control/__selfcheck__/register.mjs \
 *     services/security-api/src/modules/agent-control/__selfcheck__/readiness.ts
 *
 * Checks the configuration rules and, with the filesystem backend, the
 * directories. With PGURL set (and `psql` on the PATH) it also checks the
 * agent-control migrations. Azure Blob, Key Vault and the tenant keys are
 * probed by the endpoint only (they need the API's managed identity).
 * Prints the problems; exit code 1 when any is an error.
 */
import { execFileSync } from 'node:child_process';
import { constants as fsConstants, accessSync, statSync } from 'node:fs';
import { loadAgentControlConfig } from '../agent-control.config';
import {
  MIGRATION_MARKERS_SQL, READINESS_CHECKS, buildReport, configProblems, migrationProblems,
} from '../wire/readiness';
import type { ReadinessProblem } from '../wire/readiness';

const env = process.env;
const problems: ReadinessProblem[] = [];
const ran: string[] = READINESS_CHECKS.filter((c) => c !== 'tenant_keys' && c !== 'storage_reachable' && c !== 'migrations');

let config;
try {
  config = loadAgentControlConfig(env);
} catch (err) {
  problems.push({ check: 'environment', severity: 'error', detail: `The API would refuse to start: ${(err as Error).message}` });
}

if (config) {
  problems.push(...configProblems(config, env));
  if (config.storageBackend === 'filesystem') {
    ran.push('storage_reachable');
    for (const [key, dir, severity] of [['AGENT_ARTIFACT_DIR', config.artifactDir, 'error'], ['AGENT_ARTEFACT_UPLOAD_DIR', config.artefactUploadDir, 'warning']] as const) {
      if (!dir) continue;
      try {
        if (!statSync(dir).isDirectory()) throw new Error('not a directory');
        accessSync(dir, fsConstants.R_OK | fsConstants.W_OK);
      } catch (err) {
        problems.push({ check: 'storage_reachable', severity, detail: `${key} (${dir}) is not a readable and writable directory for this user: ${(err as Error).message}` });
      }
    }
  }
}

if (env.PGURL) {
  ran.push('migrations');
  try {
    const out = execFileSync('psql', [env.PGURL, '-v', 'ON_ERROR_STOP=1', '-qAtF', '|', '-c', MIGRATION_MARKERS_SQL],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    const rows = out.trim().split('\n').filter(Boolean).map((l) => { const [name, applied] = l.split('|'); return { name, applied }; });
    problems.push(...migrationProblems(rows));
  } catch (err) {
    problems.push({ check: 'migrations', severity: 'error', detail: `psql failed: ${String((err as any).stderr ?? (err as Error).message).trim().slice(0, 300)}` });
  }
}

const report = buildReport(problems, ran);
for (const p of report.problems) console.log(`${p.severity === 'error' ? 'ERROR  ' : 'warning'} [${p.check}] ${p.detail}`);
console.log(`\n${report.ready ? (report.problems.length ? 'READY with warnings' : 'READY') : 'NOT READY'} (checked: ${ran.join(', ')}${env.PGURL ? '' : '; set PGURL to check migrations'})`);
console.log('Also call GET /api/v1/agent-control/admin/readiness once the API runs: it probes Blob storage, Key Vault and the device CA.');
process.exit(report.ready ? 0 : 1);

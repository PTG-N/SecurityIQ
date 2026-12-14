// LOCAL PILOT ONLY: start the API with the generated secrets. The rest of
// the configuration is plain environment in docker-compose.yml.
import { accessSync, constants, mkdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { API_DIR, dbUrls, loadSecrets, refuseProduction } from './pilot-env.mjs';

refuseProduction();

// Writable data directories on the api-data volume (/data, owned by the
// image's "node" user). The API creates artefact and upload subfolders on
// first use, but its readiness check needs the roots to exist and be
// read-write before then (Agent Fleet readiness: storage_reachable). Created
// here, as the API's own user, so ownership is right; fail loudly otherwise.
for (const key of ['AGENT_ARTIFACT_DIR', 'AGENT_ARTEFACT_UPLOAD_DIR', 'AGENT_COMMAND_KEY_ROTATION_DIR']) {
  const dir = process.env[key];
  if (!dir) continue;
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (!statSync(dir).isDirectory()) throw new Error(`${key} (${dir}) is not a directory`);
  accessSync(dir, constants.R_OK | constants.W_OK);
}
const s = loadSecrets();
process.env.DATABASE_URL = dbUrls(s).app;
process.env.JWT_DEV_SECRET = s.jwt_dev_secret;
process.env.AGENT_ENROLMENT_SECRET = s.agent_enrolment_secret;
process.chdir(API_DIR);
await import(join(API_DIR, 'dist', 'main.js'));

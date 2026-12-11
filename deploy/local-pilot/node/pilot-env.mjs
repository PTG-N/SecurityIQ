// LOCAL PILOT ONLY. Shared by migrate.mjs and api.mjs: reads the secrets
// that `agentproxy pilot-init` generated into the state folder and builds
// the database URLs. Refuses NODE_ENV=production: the local pilot runs the
// API with development switches (dev sign-in, dev file keys).
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export const STATE = process.env.SIQ_STATE_DIR || '/state';
export const API_DIR = process.env.SIQ_API_DIR || '/app/services/security-api';

export function refuseProduction() {
  if (process.env.NODE_ENV === 'production') {
    console.error('local pilot: refusing to run with NODE_ENV=production (the local pilot uses development-only switches)');
    process.exit(2);
  }
}

export function loadSecrets() {
  const file = join(STATE, 'api', 'secrets.json');
  let s;
  try {
    s = JSON.parse(readFileSync(file, 'utf8'));
  } catch (err) {
    console.error(`local pilot: cannot read ${file}: ${err.message}. Run "local-pilot up" (it runs pilot-init first).`);
    process.exit(1);
  }
  for (const k of ['postgres_password', 'app_db_password', 'jwt_dev_secret', 'agent_enrolment_secret']) {
    // Generated as hex; anything else would be unsafe to put in a URL or SQL literal.
    if (typeof s[k] !== 'string' || !/^[0-9a-f]{32,128}$/.test(s[k])) {
      console.error(`local pilot: ${file} field ${k} is missing or malformed; run "local-pilot reset"`);
      process.exit(1);
    }
  }
  return s;
}

export function dbUrls(s) {
  const host = process.env.SIQ_DB_HOST || 'postgres';
  const port = process.env.SIQ_DB_PORT || '5432';
  const db = process.env.SIQ_DB_NAME || 'securityiq';
  return {
    owner: `postgres://postgres:${s.postgres_password}@${host}:${port}/${db}`,
    app: `postgres://securityiq_app:${s.app_db_password}@${host}:${port}/${db}`,
  };
}

// LOCAL PILOT ONLY: the one-shot "migrate" job of docker-compose.yml.
//
//   1. wait for Postgres;
//   2. run every TypeORM migration as the owner (npm run migration:run);
//   3. give the application role securityiq_app its generated password
//      (DEPLOY-SERVER.md 1c: "set its password after the first migration");
//   4. run the development seed (tenant "default", one user per role);
//   5. add the two local pilot users the console signs in as:
//        pilot-admin@securityiq.dev    Endpoint Security + IT Operations +
//                                      Platform Admin: fleet, tokens, policy,
//                                      propose / execute / release / restore,
//                                      revoke, evidence download, audit
//        pilot-approver@securityiq.dev CISO: approves response actions
//      (approval must come from a different person: separation of duties).
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { API_DIR, dbUrls, loadSecrets, refuseProduction } from './pilot-env.mjs';

refuseProduction();
const s = loadSecrets();
const urls = dbUrls(s);
const require = createRequire(join(API_DIR, 'package.json'));
const { Client } = require('pg');

export const PILOT_USERS = [
  { email: 'pilot-admin@securityiq.dev', name: 'Pilot Admin', roles: ['ENDPOINT_SECURITY', 'IT_OPERATIONS', 'PLATFORM_ADMIN'] },
  { email: 'pilot-approver@securityiq.dev', name: 'Pilot Approver', roles: ['CISO'] },
  // Lane detcontent: two detection engineers, so rule activation can be requested by one and approved by the other.
  { email: 'pilot-detection-1@securityiq.dev', name: 'Pilot Detection Engineer 1', roles: ['DETECTION_ENGINEER'] },
  { email: 'pilot-detection-2@securityiq.dev', name: 'Pilot Detection Engineer 2', roles: ['DETECTION_ENGINEER'] },
];

async function connect() {
  for (let i = 1; ; i++) {
    const c = new Client({ connectionString: urls.owner });
    try {
      await c.connect();
      return c;
    } catch (err) {
      await c.end().catch(() => {});
      if (i >= 60) throw err;
      console.log(`waiting for postgres (${err.code ?? err.message})`);
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
}

function npm(script) {
  const env = { ...process.env, DATABASE_OWNER_URL: urls.owner, DATABASE_URL: urls.owner, AGENT_ENROLMENT_SECRET: s.agent_enrolment_secret };
  console.log(`> npm run ${script}`);
  const r = spawnSync('npm', ['run', script], { cwd: API_DIR, env, stdio: 'inherit' });
  if (r.status !== 0) {
    console.error(`npm run ${script} failed (exit ${r.status})`);
    process.exit(1);
  }
}

const c = await connect();
await c.end();

npm('migration:run');

const db = await connect();
// Hex only (checked in loadSecrets), so the literal cannot break out.
await db.query(`ALTER ROLE securityiq_app PASSWORD '${s.app_db_password}'`);
console.log('application role password set');
await db.end();

npm('seed');

const db2 = await connect();
const t = await db2.query(`SELECT id FROM tenant WHERE slug = 'default'`);
if (!t.rows.length) {
  console.error('seed did not create the default tenant');
  process.exit(1);
}
for (const u of PILOT_USERS) {
  await db2.query(
    `INSERT INTO app_user (tenant_id, email, display_name, roles, active)
     VALUES ($1, $2, $3, $4, true)
     ON CONFLICT (tenant_id, email) DO UPDATE SET roles = EXCLUDED.roles, active = true, updated_at = now()`,
    [t.rows[0].id, u.email, u.name, u.roles],
  );
  console.log(`  pilot user ${u.email} (${u.roles.join(', ')})`);
}
await db2.end();
console.log('local pilot database ready');

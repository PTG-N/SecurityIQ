// LOCAL PILOT ONLY: start the API with the generated secrets. The rest of
// the configuration is plain environment in docker-compose.yml.
import { join } from 'node:path';
import { API_DIR, dbUrls, loadSecrets, refuseProduction } from './pilot-env.mjs';

refuseProduction();
const s = loadSecrets();
process.env.DATABASE_URL = dbUrls(s).app;
process.env.JWT_DEV_SECRET = s.jwt_dev_secret;
process.env.AGENT_ENROLMENT_SECRET = s.agent_enrolment_secret;
process.chdir(API_DIR);
await import(join(API_DIR, 'dist', 'main.js'));

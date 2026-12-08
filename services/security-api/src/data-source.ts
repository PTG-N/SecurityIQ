import 'reflect-metadata';
import * as path from 'path';
import { config as loadEnv } from 'dotenv';
import { DataSource } from 'typeorm';
import * as entities from './entities';

// Load the repo-root .env so `npm run migrate` works from any directory
// without the caller having to source it first.
loadEnv({ path: path.resolve(__dirname, '../../../.env') });

/**
 * TypeORM CLI data source, used for migrations only.
 *
 * Migrations must run as the OWNER role (DATABASE_OWNER_URL) because they
 * create the non-owner application role and force RLS. The running API uses
 * DATABASE_URL, which points at securityiq_app.
 */
export default new DataSource({
  type: 'postgres',
  url: process.env.DATABASE_OWNER_URL
    ?? process.env.DATABASE_URL
    ?? 'postgres://postgres:postgres@localhost:5442/securityiq',
  entities: Object.values(entities).filter((e: any) => typeof e === 'function'),
  migrations: ['src/migrations/*.ts'],
  synchronize: false,
  logging: ['error', 'warn'],
});

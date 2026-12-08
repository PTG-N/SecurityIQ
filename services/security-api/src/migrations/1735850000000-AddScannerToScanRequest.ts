import { MigrationInterface, QueryRunner } from 'typeorm';

export class AddScannerToScanRequest1735850000000 implements MigrationInterface {
  name = 'AddScannerToScanRequest1735850000000';

  public async up(q: QueryRunner): Promise<void> {
    // 1. Add scanner column defaulting to 'gvm'
    await q.query(`ALTER TABLE scan_request ADD COLUMN IF NOT EXISTS scanner text NOT NULL DEFAULT 'gvm'`);

    // 2. Drop profile check constraint and recreate it to include Nuclei profiles
    await q.query(`ALTER TABLE scan_request DROP CONSTRAINT IF EXISTS scan_request_profile_ck`);
    await q.query(`
      ALTER TABLE scan_request
        ADD CONSTRAINT scan_request_profile_ck
        CHECK (scan_profile IN ('discovery', 'full_and_fast', 'full_and_deep', 'unauthenticated', 'authenticated', 'both'))
    `);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`ALTER TABLE scan_request DROP CONSTRAINT IF EXISTS scan_request_profile_ck`);
    await q.query(`
      ALTER TABLE scan_request
        ADD CONSTRAINT scan_request_profile_ck
        CHECK (scan_profile IN ('discovery', 'full_and_fast', 'full_and_deep'))
    `);
    await q.query(`ALTER TABLE scan_request DROP COLUMN IF EXISTS scanner`);
  }
}

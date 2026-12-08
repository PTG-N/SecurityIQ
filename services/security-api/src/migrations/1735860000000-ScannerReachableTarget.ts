import { MigrationInterface, QueryRunner } from 'typeorm';

/** A scanner route is operational configuration, not endpoint identity. */
export class ScannerReachableTarget1735860000000 implements MigrationInterface {
  name = 'ScannerReachableTarget1735860000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query('ALTER TABLE endpoint ADD COLUMN IF NOT EXISTS scan_target text');
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query('ALTER TABLE endpoint DROP COLUMN IF EXISTS scan_target');
  }
}

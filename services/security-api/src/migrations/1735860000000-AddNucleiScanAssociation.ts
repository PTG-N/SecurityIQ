import { MigrationInterface, QueryRunner } from 'typeorm';

export class AddNucleiScanAssociation1735860000000 implements MigrationInterface {
  name = 'AddNucleiScanAssociation1735860000000';

  public async up(q: QueryRunner): Promise<void> {
    /*
     * Nuclei findings need an explicit association with the SecurityIQ scan
     * request that produced them.
     *
     * Existing GVM findings continue using scan_report_id for the external
     * GVM report ID.
     *
     * For Nuclei, scan_report_id will contain the SecurityIQ requestKey.
     */
    await q.query(`
      CREATE INDEX IF NOT EXISTS vulnerability_scan_report_idx
      ON vulnerability(tenant_id, scan_report_id)
    `);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`
      DROP INDEX IF EXISTS vulnerability_scan_report_idx
    `);
  }
}

import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Lane ti (docs/agent/THREAT-INTEL.md 3.1): the threat-intelligence
 * indicator set is a pushed, signed artefact kind,
 * ARTIFACT_KIND_INDICATOR_SET (proto 10).
 *
 * ADDITIVE ONLY: the release kind CHECK is WIDENED; every row valid before
 * stays valid.
 */
export class AgentIndicatorSetKind1736097000000 implements MigrationInterface {
  name = 'AgentIndicatorSetKind1736097000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`ALTER TABLE agent_artifact_release DROP CONSTRAINT agent_artifact_release_kind_ck`);
    await q.query(`
      ALTER TABLE agent_artifact_release ADD CONSTRAINT agent_artifact_release_kind_ck CHECK (kind IN (
        'ARTIFACT_KIND_AGENT_BINARY', 'ARTIFACT_KIND_RULE_BUNDLE', 'ARTIFACT_KIND_YARA_SET',
        'ARTIFACT_KIND_PATCH_CATALOGUE', 'ARTIFACT_KIND_QUERY_CATALOGUE', 'ARTIFACT_KIND_HASH_SET',
        'ARTIFACT_KIND_WEB_CATEGORIES', 'ARTIFACT_KIND_INDICATOR_SET'))`);
  }

  public async down(q: QueryRunner): Promise<void> {
    // Narrowing back fails while rows use the new kind; that is intended.
    await q.query(`ALTER TABLE agent_artifact_release DROP CONSTRAINT agent_artifact_release_kind_ck`);
    await q.query(`
      ALTER TABLE agent_artifact_release ADD CONSTRAINT agent_artifact_release_kind_ck CHECK (kind IN (
        'ARTIFACT_KIND_AGENT_BINARY', 'ARTIFACT_KIND_RULE_BUNDLE', 'ARTIFACT_KIND_YARA_SET',
        'ARTIFACT_KIND_PATCH_CATALOGUE', 'ARTIFACT_KIND_QUERY_CATALOGUE', 'ARTIFACT_KIND_HASH_SET',
        'ARTIFACT_KIND_WEB_CATEGORIES'))`);
  }
}

import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Decision 14 (batch Z): webfilter category lists are a pushed, signed
 * artefact kind, ARTIFACT_KIND_WEB_CATEGORIES (proto 9).
 *
 * ADDITIVE ONLY: the release kind CHECK is WIDENED; every row valid before
 * stays valid.
 */
export class AgentWebCategoriesKind1736015000000 implements MigrationInterface {
  name = 'AgentWebCategoriesKind1736015000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`ALTER TABLE agent_artifact_release DROP CONSTRAINT agent_artifact_release_kind_ck`);
    await q.query(`
      ALTER TABLE agent_artifact_release ADD CONSTRAINT agent_artifact_release_kind_ck CHECK (kind IN (
        'ARTIFACT_KIND_AGENT_BINARY', 'ARTIFACT_KIND_RULE_BUNDLE', 'ARTIFACT_KIND_YARA_SET',
        'ARTIFACT_KIND_PATCH_CATALOGUE', 'ARTIFACT_KIND_QUERY_CATALOGUE', 'ARTIFACT_KIND_HASH_SET',
        'ARTIFACT_KIND_WEB_CATEGORIES'))`);
  }

  public async down(q: QueryRunner): Promise<void> {
    // Narrowing back fails while rows use the new kind; that is intended.
    await q.query(`ALTER TABLE agent_artifact_release DROP CONSTRAINT agent_artifact_release_kind_ck`);
    await q.query(`
      ALTER TABLE agent_artifact_release ADD CONSTRAINT agent_artifact_release_kind_ck CHECK (kind IN (
        'ARTIFACT_KIND_AGENT_BINARY', 'ARTIFACT_KIND_RULE_BUNDLE', 'ARTIFACT_KIND_YARA_SET',
        'ARTIFACT_KIND_PATCH_CATALOGUE', 'ARTIFACT_KIND_QUERY_CATALOGUE', 'ARTIFACT_KIND_HASH_SET'))`);
  }
}

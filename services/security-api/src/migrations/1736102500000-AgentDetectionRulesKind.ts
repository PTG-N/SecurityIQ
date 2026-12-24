import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Lane detcontent (docs/agent/DETECTION-CONTENT.md 3): the Sigma-style
 * behaviour rule set is a pushed, signed artefact kind,
 * ARTIFACT_KIND_DETECTION_RULES (proto 11).
 *
 * ADDITIVE ONLY: the release kind CHECK is WIDENED from its current values
 * (other lanes may have widened it too); every row valid before stays valid.
 */
const KIND = 'ARTIFACT_KIND_DETECTION_RULES';

export class AgentDetectionRulesKind1736102500000 implements MigrationInterface {
  name = 'AgentDetectionRulesKind1736102500000';

  private async current(q: QueryRunner): Promise<string[]> {
    const rows = await q.query(`SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint
      WHERE conrelid = to_regclass('public.agent_artifact_release') AND conname = 'agent_artifact_release_kind_ck'`);
    if (!rows?.length) throw new Error('agent_artifact_release_kind_ck not found');
    const kinds = [...String(rows[0].def).matchAll(/'([A-Z0-9_]+)'/g)].map((m) => m[1]);
    for (const k of kinds) if (!/^ARTIFACT_KIND_[A-Z0-9_]+$/.test(k)) throw new Error(`unexpected kind ${k}`);
    return kinds;
  }

  private async set(q: QueryRunner, kinds: string[]) {
    await q.query(`ALTER TABLE agent_artifact_release DROP CONSTRAINT agent_artifact_release_kind_ck`);
    await q.query(`ALTER TABLE agent_artifact_release ADD CONSTRAINT agent_artifact_release_kind_ck CHECK (kind IN (${
      kinds.map((k) => `'${k}'`).join(', ')}))`);
  }

  public async up(q: QueryRunner): Promise<void> {
    const kinds = await this.current(q);
    if (!kinds.includes(KIND)) await this.set(q, [...kinds, KIND]);
  }

  public async down(q: QueryRunner): Promise<void> {
    // Narrowing back fails while rows use the new kind; that is intended.
    await this.set(q, (await this.current(q)).filter((k) => k !== KIND));
  }
}

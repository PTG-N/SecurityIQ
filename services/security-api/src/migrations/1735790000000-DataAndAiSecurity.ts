import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Data Security and AI Security storage.
 *
 * Adds only what existing tables could not carry: a data-asset model and a
 * persisted policy-decision record. Everything else reuses D1/D2/D4 tables that
 * were already present.
 */
export class DataAndAiSecurity1735790000000 implements MigrationInterface {
  name = 'DataAndAiSecurity1735790000000';

  private readonly tables = ['data_asset', 'policy_decision'];

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE data_asset (
        id                        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id                 uuid NOT NULL REFERENCES tenant(id),
        asset_key                 text NOT NULL,
        name                      text NOT NULL,
        asset_type                text NOT NULL DEFAULT 'file',
        location                  text,
        device_id                 text,
        classification            text NOT NULL DEFAULT 'internal',
        classification_source     text NOT NULL DEFAULT 'inferred',
        classification_confidence numeric(4,3) NOT NULL DEFAULT 0.5,
        owner                     text,
        business_unit             text,
        scope                     text,
        content_fingerprint       text,
        inspection_ref            text,
        size_bytes                bigint,
        first_seen_at             timestamptz NOT NULL,
        last_seen_at              timestamptz NOT NULL,
        created_at                timestamptz NOT NULL DEFAULT now(),
        updated_at                timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT data_asset_key_uk UNIQUE (tenant_id, asset_key),
        CONSTRAINT data_asset_classification_ck
          CHECK (classification IN ('restricted','confidential','internal','public')),
        -- A classification nobody can justify cannot be appealed, and every one
        -- of these will eventually be appealed.
        CONSTRAINT data_asset_source_ck
          CHECK (classification_source IN ('declared','pattern','inherited','inferred','external_dlp'))
      )`);
    await q.query(`CREATE INDEX data_asset_classification_idx ON data_asset(tenant_id, classification)`);
    await q.query(`CREATE INDEX data_asset_device_idx ON data_asset(tenant_id, device_id)`);

    await q.query(`
      CREATE TABLE policy_decision (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        decision_key        text NOT NULL,
        kind                text NOT NULL,
        decision            text NOT NULL,
        actor_type          text NOT NULL,
        actor_id            text NOT NULL,
        device_id           text,
        resource_id         text,
        classification      text,
        destination_id      text,
        trust_state         text,
        matched_rules       jsonb NOT NULL DEFAULT '[]',
        explanation         text NOT NULL,
        recommended_actions text[] NOT NULL DEFAULT '{}',
        response_action_key text,
        decided_at          timestamptz NOT NULL,
        created_at          timestamptz NOT NULL DEFAULT now(),
        updated_at          timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT policy_decision_key_uk UNIQUE (tenant_id, decision_key),
        CONSTRAINT policy_decision_value_ck
          CHECK (decision IN ('ALLOW','MONITOR','WARN','RESTRICT','BLOCK')),
        CONSTRAINT policy_decision_kind_ck
          CHECK (kind IN ('data_movement','agent_tool','agent_data_access','agent_destination')),
        -- An enforcement nobody can explain is an enforcement nobody can appeal.
        CONSTRAINT policy_decision_explained_ck CHECK (length(explanation) > 0)
      )`);
    await q.query(`CREATE INDEX policy_decision_time_idx ON policy_decision(tenant_id, decided_at DESC)`);
    await q.query(`CREATE INDEX policy_decision_value_idx ON policy_decision(tenant_id, decision)`);
    await q.query(`CREATE INDEX policy_decision_actor_idx ON policy_decision(tenant_id, actor_id)`);

    for (const table of this.tables) {
      await q.query(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${table}_tenant_isolation ON ${table}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
      `);
      await q.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ${table} TO securityiq_app`);
    }

    // A policy decision is the record of an enforcement. It is evidence.
    await q.query(`REVOKE DELETE ON policy_decision FROM securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    for (const table of ['policy_decision', 'data_asset']) {
      await q.query(`DROP TABLE IF EXISTS ${table} CASCADE`);
    }
  }
}

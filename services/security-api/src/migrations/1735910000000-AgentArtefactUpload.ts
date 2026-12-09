import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Artefact uploads (docs/agent/WIRE.md "Artefact upload";
 * docs/agent/proposals/collect-artefact-upload.md): one row per
 * COLLECT_ARTEFACT command whose bundle an agent uploads.
 *
 * ADDITIVE ONLY: one new table; nothing existing is touched.
 *
 * - One upload per command: UNIQUE (command_id), the command must exist.
 * - The chunk count is ceil(size / 4 MiB), enforced here too.
 * - A complete row names its artefact id, storage key, format, stored_at
 *   and expires_at (retention, default 30 days).
 * - States: receiving → complete → expired (retention sweep), or
 *   receiving → rejected (hash mismatch) / abandoned (incomplete after 24 h).
 *   Bundle bytes are deleted from storage; the row stays as the record of
 *   what was uploaded, so the application may not DELETE rows.
 *
 * FORCED row-level security and grants to securityiq_app, exactly as
 * migration 001 established.
 */
export class AgentArtefactUpload1735910000000 implements MigrationInterface {
  name = 'AgentArtefactUpload1735910000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE agent_artefact_upload (
        id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id    uuid NOT NULL REFERENCES tenant(id),
        device_id    text NOT NULL,
        command_id   uuid NOT NULL REFERENCES agent_command(id),
        artefact_id  uuid,
        sha256       text NOT NULL,
        size         bigint NOT NULL,
        chunks       int NOT NULL,
        format       text,
        state        text NOT NULL DEFAULT 'receiving',
        storage_key  text,
        detail       text,
        stored_at    timestamptz,
        expires_at   timestamptz,
        deleted_at   timestamptz,
        created_at   timestamptz NOT NULL DEFAULT now(),
        updated_at   timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT agent_artefact_upload_command_uk UNIQUE (command_id),
        CONSTRAINT agent_artefact_upload_artefact_uk UNIQUE (artefact_id),
        CONSTRAINT agent_artefact_upload_device_ck CHECK (device_id ~ '^DEV-[0-9A-F]{16}$'),
        CONSTRAINT agent_artefact_upload_sha256_ck CHECK (sha256 ~ '^[0-9a-f]{64}$'),
        CONSTRAINT agent_artefact_upload_size_ck CHECK (size > 0 AND size <= 2147483648),
        CONSTRAINT agent_artefact_upload_chunks_ck CHECK (chunks = (size + 4194303) / 4194304),
        CONSTRAINT agent_artefact_upload_state_ck CHECK (state IN ('receiving','complete','rejected','abandoned','expired')),
        CONSTRAINT agent_artefact_upload_format_ck CHECK (format IS NULL OR format = 'securityiq.collect.bundle/v1'),
        CONSTRAINT agent_artefact_upload_complete_ck CHECK (state NOT IN ('complete','expired') OR (
          artefact_id IS NOT NULL AND storage_key IS NOT NULL AND format IS NOT NULL
          AND stored_at IS NOT NULL AND expires_at IS NOT NULL)),
        CONSTRAINT agent_artefact_upload_expiry_ck CHECK (expires_at IS NULL OR expires_at > stored_at)
      )`);
    await q.query(`CREATE INDEX agent_artefact_upload_sweep_idx ON agent_artefact_upload(tenant_id, state, created_at)
                     WHERE deleted_at IS NULL`);
    await q.query(`CREATE INDEX agent_artefact_upload_expiry_idx ON agent_artefact_upload(tenant_id, expires_at)
                     WHERE state = 'complete'`);
    await q.query(`CREATE INDEX agent_artefact_upload_device_idx ON agent_artefact_upload(tenant_id, device_id, created_at)`);

    await q.query(`ALTER TABLE agent_artefact_upload ENABLE ROW LEVEL SECURITY`);
    await q.query(`ALTER TABLE agent_artefact_upload FORCE ROW LEVEL SECURITY`);
    await q.query(`
      CREATE POLICY agent_artefact_upload_tenant_isolation ON agent_artefact_upload
        USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    `);
    await q.query(`GRANT SELECT, INSERT, UPDATE ON agent_artefact_upload TO securityiq_app`);
    await q.query(`REVOKE DELETE ON agent_artefact_upload FROM securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP TABLE IF EXISTS agent_artefact_upload`);
  }
}

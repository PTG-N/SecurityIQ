import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * SR-07 (security review 2026-12-10), server side: releases of pushed agent
 * artefacts (agent binary, rule bundle, YARA set, patch and query catalogues,
 * hash set: proto kinds 1–5 and 8).
 *
 * The agent refuses an artefact whose version is not newer than the highest
 * it ever installed of that kind (dotted numeric comparison, missing parts
 * = 0; internal/agent/update.go). This table records which tenant published
 * which version, platform and arch, with the SHA-256 and size the server
 * COMPUTED while storing the body, and its trigger makes versions increase
 * monotonically per tenant and kind:
 *
 * - `version` must be dotted numeric (optional leading "v", 1–8 parts of at
 *   most 18 digits); the trigger derives `version_key` (numeric[], trailing
 *   zeros trimmed so "1.0" = "1") itself, never trusting the application;
 * - under a per-(tenant, kind) advisory lock, an insert whose key is lower
 *   than the highest published is refused, and one EQUAL to it only when it
 *   is spelled identically and adds a platform/arch that overlaps no build
 *   of that version (further builds of one release). SQLSTATE SQ409.
 *
 * Devices of a tenant are served only bytes matching that tenant's rows,
 * stored under the tenant's own prefix, so tenants never share versions.
 *
 * ADDITIVE ONLY: one new table, its trigger function, and one nullable
 * column on agent_heartbeat (`update_notices`: which version per kind was
 * last announced, and when). FORCED row-level security; the app may SELECT
 * and INSERT only (a release is a record, never rewritten or removed).
 */
export class AgentArtifactRelease1735950000000 implements MigrationInterface {
  name = 'AgentArtifactRelease1735950000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE agent_artifact_release (
        id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id      uuid NOT NULL REFERENCES tenant(id),
        kind           text NOT NULL,
        version        text NOT NULL,
        version_key    numeric[] NOT NULL,
        platform       text NOT NULL,
        arch           text NOT NULL,
        sha256         text NOT NULL,
        size           bigint NOT NULL,
        published_by   text NOT NULL,
        published_at   timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT agent_artifact_release_uk UNIQUE (tenant_id, kind, version, platform, arch),
        CONSTRAINT agent_artifact_release_kind_ck CHECK (kind IN (
          'ARTIFACT_KIND_AGENT_BINARY', 'ARTIFACT_KIND_RULE_BUNDLE', 'ARTIFACT_KIND_YARA_SET',
          'ARTIFACT_KIND_PATCH_CATALOGUE', 'ARTIFACT_KIND_QUERY_CATALOGUE', 'ARTIFACT_KIND_HASH_SET')),
        CONSTRAINT agent_artifact_release_version_ck CHECK (version ~ '^v?[0-9]{1,18}(\\.[0-9]{1,18}){0,7}$'),
        CONSTRAINT agent_artifact_release_platform_ck CHECK (platform IN ('windows','darwin','linux','any')),
        CONSTRAINT agent_artifact_release_arch_ck CHECK (arch IN ('amd64','arm64','any')),
        CONSTRAINT agent_artifact_release_sha256_ck CHECK (sha256 ~ '^[0-9a-f]{64}$'),
        CONSTRAINT agent_artifact_release_size_ck CHECK (size > 0)
      )`);
    await q.query(`CREATE INDEX agent_artifact_release_key_ix ON agent_artifact_release (tenant_id, kind, version_key)`);
    await q.query(`
      CREATE FUNCTION agent_artifact_release_guard() RETURNS trigger LANGUAGE plpgsql AS $fn$
      DECLARE
        parts text[];
        k numeric[] := '{}';
        top numeric[];
        i int;
      BEGIN
        IF NEW.version !~ '^v?[0-9]{1,18}(\\.[0-9]{1,18}){0,7}$' THEN
          RAISE EXCEPTION 'agent_artifact_release: version % is not dotted numeric', NEW.version USING ERRCODE = 'check_violation';
        END IF;
        parts := string_to_array(regexp_replace(NEW.version, '^v', ''), '.');
        FOR i IN 1 .. array_length(parts, 1) LOOP
          k := k || parts[i]::numeric;
        END LOOP;
        WHILE coalesce(array_length(k, 1), 0) > 0 AND k[array_length(k, 1)] = 0 LOOP
          k := k[1 : array_length(k, 1) - 1];
        END LOOP;
        NEW.version_key := k;

        PERFORM pg_advisory_xact_lock(hashtextextended('agent_artifact_release/' || NEW.tenant_id::text || '/' || NEW.kind, 0));
        SELECT max(version_key) INTO top FROM agent_artifact_release WHERE tenant_id = NEW.tenant_id AND kind = NEW.kind;
        IF top IS NOT NULL THEN
          IF k < top THEN
            RAISE EXCEPTION 'agent_artifact_release: version % of % is lower than the highest published version', NEW.version, NEW.kind
              USING ERRCODE = 'SQ409';
          ELSIF k = top AND EXISTS (
            SELECT 1 FROM agent_artifact_release r
            WHERE r.tenant_id = NEW.tenant_id AND r.kind = NEW.kind AND r.version_key = k
              AND (r.version <> NEW.version
                OR ((r.platform = NEW.platform OR r.platform = 'any' OR NEW.platform = 'any')
                AND (r.arch = NEW.arch OR r.arch = 'any' OR NEW.arch = 'any')))
          ) THEN
            RAISE EXCEPTION 'agent_artifact_release: version % of % is already published for an overlapping platform/arch', NEW.version, NEW.kind
              USING ERRCODE = 'SQ409';
          END IF;
        END IF;
        RETURN NEW;
      END
      $fn$`);
    await q.query(`
      CREATE TRIGGER agent_artifact_release_guard BEFORE INSERT ON agent_artifact_release
        FOR EACH ROW EXECUTE FUNCTION agent_artifact_release_guard()`);
    await q.query(`ALTER TABLE agent_artifact_release ENABLE ROW LEVEL SECURITY`);
    await q.query(`ALTER TABLE agent_artifact_release FORCE ROW LEVEL SECURITY`);
    await q.query(`
      CREATE POLICY agent_artifact_release_tenant_isolation ON agent_artifact_release
        USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    `);
    await q.query(`GRANT SELECT, INSERT ON agent_artifact_release TO securityiq_app`);
    await q.query(`REVOKE UPDATE, DELETE, TRUNCATE ON agent_artifact_release FROM securityiq_app`);
    await q.query(`ALTER TABLE agent_heartbeat ADD COLUMN update_notices jsonb`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`ALTER TABLE agent_heartbeat DROP COLUMN IF EXISTS update_notices`);
    await q.query(`DROP TABLE IF EXISTS agent_artifact_release`);
    await q.query(`DROP FUNCTION IF EXISTS agent_artifact_release_guard()`);
  }
}

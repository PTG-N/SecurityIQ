import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Central endpoint and device management.
 *
 * ── WHAT THIS MIGRATION DELIBERATELY DOES NOT DO ─────────────────────────────
 * It creates NO new entity for Employee, Device or Asset, because all three
 * already exist:
 *
 *   Employee → `identity_principal`, which the entity comment already describes
 *              as "the population an external platform enforces policy on,
 *              which may be every employee", and which is deliberately kept
 *              separate from `app_user` (the handful who sign in).
 *   Device   → `endpoint`, which already carries device class, business unit,
 *              serial, tags and a `discovered` identity state for devices
 *              nobody has attributed yet.
 *   Agent    → `device_agent` for the SecurityIQ agent.
 *
 * A second Employee or Device table would split the population in half and
 * leave every later query guessing which half to read.
 *
 * ── WHAT IT ADDS ─────────────────────────────────────────────────────────────
 * Two foreign keys that make existing relationships resolvable, and a Wazuh
 * agent projection. Wazuh runs one agent per endpoint, so its agent state is a
 * 1:1 fact about an endpoint — a separate `wazuh_agent` table would be these
 * same columns wearing a disguise, plus a join.
 *
 * Every column is NULLABLE and every default is chosen so that EXISTING ROWS
 * REMAIN VALID without a backfill. `device_agent` is not touched: its unique
 * (tenant, device) index is relied upon by `IdentityService.get()`, and
 * widening it to also hold Wazuh agents would silently change which agent that
 * existing query returns.
 *
 * ── SCALE ────────────────────────────────────────────────────────────────────
 * ~5,000 endpoint rows at target scale. Raw Wazuh telemetry stays in the Wazuh
 * indexer; what lands here is agent IDENTITY and STATUS, which is domain state,
 * not telemetry.
 */
export class EndpointManagement1735840000000 implements MigrationInterface {
  name = 'EndpointManagement1735840000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      ALTER TABLE endpoint
        -- Resolvable employee link. primary_owner stays as the free-text
        -- fallback label so nothing that reads it today breaks.
        ADD COLUMN IF NOT EXISTS owner_principal_id   uuid,
        ADD COLUMN IF NOT EXISTS location_id          uuid,

        -- Is this device under security management, and to what degree?
        -- Defaults to 'unknown' rather than 'unmanaged': an existing row has
        -- not been assessed, and asserting it is unmanaged would manufacture
        -- a coverage gap that was never measured.
        ADD COLUMN IF NOT EXISTS management_state     text NOT NULL DEFAULT 'unknown',
        ADD COLUMN IF NOT EXISTS enrollment_status    text NOT NULL DEFAULT 'not_enrolled',
        ADD COLUMN IF NOT EXISTS agent_lifecycle_state text,

        ADD COLUMN IF NOT EXISTS ip_address           inet,
        ADD COLUMN IF NOT EXISTS mac_address          text,

        -- ── Wazuh agent projection ──────────────────────────────────────────
        ADD COLUMN IF NOT EXISTS wazuh_agent_id       text,
        ADD COLUMN IF NOT EXISTS wazuh_agent_version  text,
        ADD COLUMN IF NOT EXISTS wazuh_agent_status   text,
        ADD COLUMN IF NOT EXISTS wazuh_last_keepalive timestamptz,
        ADD COLUMN IF NOT EXISTS wazuh_groups         text[] NOT NULL DEFAULT '{}',
        -- When the projection was last refreshed. NULL means never synced,
        -- which is NOT the same as "synced and found nothing".
        ADD COLUMN IF NOT EXISTS wazuh_synced_at      timestamptz
    `);

    // Foreign keys added separately so a pre-existing row with a NULL link is
    // never rejected. ON DELETE SET NULL: retiring an employee must not delete
    // the device record — the device outlives the employment.
    await q.query(`
      ALTER TABLE endpoint DROP CONSTRAINT IF EXISTS endpoint_owner_principal_fk`);
    await q.query(`
      ALTER TABLE endpoint
        ADD CONSTRAINT endpoint_owner_principal_fk
        FOREIGN KEY (owner_principal_id) REFERENCES identity_principal(id) ON DELETE SET NULL`);

    await q.query(`
      ALTER TABLE endpoint DROP CONSTRAINT IF EXISTS endpoint_location_fk`);
    await q.query(`
      ALTER TABLE endpoint
        ADD CONSTRAINT endpoint_location_fk
        FOREIGN KEY (location_id) REFERENCES location(id) ON DELETE SET NULL`);

    await q.query(`
      ALTER TABLE endpoint DROP CONSTRAINT IF EXISTS endpoint_management_state_ck`);
    await q.query(`
      ALTER TABLE endpoint
        ADD CONSTRAINT endpoint_management_state_ck
        CHECK (management_state IN
          ('managed','unmanaged','unsupported','decommissioned','unknown'))`);

    await q.query(`
      ALTER TABLE endpoint DROP CONSTRAINT IF EXISTS endpoint_enrollment_status_ck`);
    await q.query(`
      ALTER TABLE endpoint
        ADD CONSTRAINT endpoint_enrollment_status_ck
        CHECK (enrollment_status IN
          ('not_enrolled','pending','enrolled','failed','revoked'))`);

    // The lifecycle vocabulary from §6, verbatim. NULL is permitted and means
    // "no agent", which is a different state from any of these.
    await q.query(`
      ALTER TABLE endpoint DROP CONSTRAINT IF EXISTS endpoint_agent_lifecycle_ck`);
    await q.query(`
      ALTER TABLE endpoint
        ADD CONSTRAINT endpoint_agent_lifecycle_ck
        CHECK (agent_lifecycle_state IS NULL OR agent_lifecycle_state IN
          ('ENROLL','ACTIVE','OFFLINE','UPGRADE_REQUIRED','DISABLED','DECOMMISSIONED'))`);

    await q.query(`
      ALTER TABLE endpoint DROP CONSTRAINT IF EXISTS endpoint_mac_address_ck`);
    await q.query(`
      ALTER TABLE endpoint
        ADD CONSTRAINT endpoint_mac_address_ck
        CHECK (mac_address IS NULL OR mac_address ~* '^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$')`);

    // ── Indexes for the fleet views ───────────────────────────────────────────
    await q.query(`CREATE INDEX IF NOT EXISTS endpoint_management_state_idx
                     ON endpoint(tenant_id, management_state)`);
    await q.query(`CREATE INDEX IF NOT EXISTS endpoint_owner_idx
                     ON endpoint(tenant_id, owner_principal_id)`);
    await q.query(`CREATE INDEX IF NOT EXISTS endpoint_location_idx
                     ON endpoint(tenant_id, location_id)`);
    await q.query(`CREATE INDEX IF NOT EXISTS endpoint_lifecycle_idx
                     ON endpoint(tenant_id, agent_lifecycle_state)`);
    // Duplicate-agent detection reads this. Deliberately NOT unique: Wazuh can
    // legitimately report a reused agent id after a re-enrolment, and a unique
    // index would make the sync fail instead of making the duplicate visible.
    await q.query(`CREATE INDEX IF NOT EXISTS endpoint_wazuh_agent_idx
                     ON endpoint(tenant_id, wazuh_agent_id)
                   WHERE wazuh_agent_id IS NOT NULL`);
  }

  public async down(q: QueryRunner): Promise<void> {
    for (const idx of [
      'endpoint_management_state_idx', 'endpoint_owner_idx', 'endpoint_location_idx',
      'endpoint_lifecycle_idx', 'endpoint_wazuh_agent_idx',
    ]) {
      await q.query(`DROP INDEX IF EXISTS ${idx}`);
    }
    for (const ck of [
      'endpoint_owner_principal_fk', 'endpoint_location_fk',
      'endpoint_management_state_ck', 'endpoint_enrollment_status_ck',
      'endpoint_agent_lifecycle_ck', 'endpoint_mac_address_ck',
    ]) {
      await q.query(`ALTER TABLE endpoint DROP CONSTRAINT IF EXISTS ${ck}`);
    }
    await q.query(`
      ALTER TABLE endpoint
        DROP COLUMN IF EXISTS owner_principal_id,
        DROP COLUMN IF EXISTS location_id,
        DROP COLUMN IF EXISTS management_state,
        DROP COLUMN IF EXISTS enrollment_status,
        DROP COLUMN IF EXISTS agent_lifecycle_state,
        DROP COLUMN IF EXISTS ip_address,
        DROP COLUMN IF EXISTS mac_address,
        DROP COLUMN IF EXISTS wazuh_agent_id,
        DROP COLUMN IF EXISTS wazuh_agent_version,
        DROP COLUMN IF EXISTS wazuh_agent_status,
        DROP COLUMN IF EXISTS wazuh_last_keepalive,
        DROP COLUMN IF EXISTS wazuh_groups,
        DROP COLUMN IF EXISTS wazuh_synced_at`);
  }
}

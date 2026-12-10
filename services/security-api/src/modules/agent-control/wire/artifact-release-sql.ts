/**
 * SQL of the pushed-artefact release registry (migration
 * 1735950000000-AgentArtifactRelease). Shared by AgentArtifactReleaseService
 * and the Postgres self-check, so the self-check runs exactly these
 * statements as `securityiq_app` under forced RLS.
 */

/** Every build of one tenant and kind. $1 tenant, $2 kind. */
export const RELEASE_BUILDS_SQL = `
  SELECT kind, version, platform, arch, sha256, size::text AS size
  FROM agent_artifact_release WHERE tenant_id = $1 AND kind = $2`;

/**
 * Record a build. The BEFORE INSERT trigger derives version_key and refuses
 * a non-increasing version (SQLSTATE SQ409) under a per-(tenant, kind) lock.
 * $1 tenant, $2 kind, $3 version, $4 platform, $5 arch, $6 sha256, $7 size, $8 actor.
 */
export const RELEASE_INSERT_SQL = `
  INSERT INTO agent_artifact_release (tenant_id, kind, version, version_key, platform, arch, sha256, size, published_by)
  VALUES ($1, $2, $3, '{}', $4, $5, $6, $7, $8)`;

/** The builds of one version (serving). $1 tenant, $2 kind, $3 version. */
export const RELEASE_VERSION_SQL = `
  SELECT kind, version, platform, arch, sha256, size::text AS size
  FROM agent_artifact_release WHERE tenant_id = $1 AND kind = $2 AND version = $3`;

/**
 * Per kind, the builds of the highest version that can serve a device of
 * platform $2 without knowing its arch (arch 'any', platform $2 or 'any').
 * $1 tenant, $2 platform.
 */
export const RELEASE_FOR_DEVICE_SQL = `
  SELECT r.kind, r.version, r.platform, r.arch, r.sha256, r.size::text AS size
  FROM agent_artifact_release r
  WHERE r.tenant_id = $1 AND r.arch = 'any' AND r.platform IN ($2, 'any')
    AND r.version_key = (
      SELECT max(x.version_key) FROM agent_artifact_release x
      WHERE x.tenant_id = r.tenant_id AND x.kind = r.kind AND x.arch = 'any' AND x.platform IN ($2, 'any'))`;

/** SQLSTATE the trigger raises for a non-increasing version. */
export const RELEASE_CONFLICT_SQLSTATE = 'SQ409';

/**
 * SR-08: the per-tenant software package registry (migration
 * 1735940000000). Shared by AgentSoftwareCatalogService and the Postgres
 * self-check. Every statement filters on tenant_id ($1); RLS forces it too.
 */

/** Record a publication ($1 tenant, $2 id, $3 platform, $4 arch, $5 format, $6 sha256, $7 size, $8 product, $9 msi code, $10 actor). */
export const RECORD_SOFTWARE_SQL = `
  INSERT INTO agent_software_package (tenant_id, software_id, platform, arch, format, sha256, size, product, msi_product_code, published_by)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10)
  RETURNING id`;

/**
 * The SHA-256s this tenant published for an id on a platform, for the
 * agent's arch or for any arch ($1 tenant, $2 id, $3 platform, $4 arch).
 */
export const VISIBLE_SOFTWARE_SQL = `
  SELECT sha256 FROM agent_software_package
   WHERE tenant_id = $1 AND software_id = $2 AND platform = $3 AND arch IN ($4, 'any')`;

/** Any publication of this id for this platform in the tenant ($1 tenant, $2 id, $3 platform). */
export const SOFTWARE_FOR_PLATFORM_SQL = `
  SELECT 1 FROM agent_software_package WHERE tenant_id = $1 AND software_id = $2 AND platform = $3 LIMIT 1`;

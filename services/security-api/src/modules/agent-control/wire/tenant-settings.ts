/**
 * Per-tenant agent-control limits (agent_tenant_settings, migration
 * 1735920000000). A tenant may LOWER the server-wide caps for itself, never
 * raise them:
 *
 * | Column                     | Lowers                                  |
 * | max_artefact_upload_bytes  | AGENT_ARTEFACT_UPLOAD_MAX_BYTES (200 MiB) |
 * | max_software_package_bytes | AGENT_SOFTWARE_PACKAGE_MAX_BYTES (2 GB) for this tenant's uploads, INSTALL_SOFTWARE and package downloads |
 * | upload_retention_days      | AGENT_ARTEFACT_RETENTION_DAYS (30)       |
 *
 * NULL means "the server value". A stored value above the server cap (the
 * cap was lowered after it was set) is ignored: the effective limit is
 * always min(server cap, tenant value). Setting a value above the cap is
 * refused (400), so an operator is never told a limit is in force that is not.
 *
 * Dependency-free: the service, the admin controller and the Postgres
 * self-check share it.
 */

export interface ServerCaps {
  artefactUploadMaxBytes: number;
  softwarePackageMaxBytes: number;
  artefactRetentionDays: number;
}

export interface TenantSettings {
  maxArtefactUploadBytes: number | null;
  maxSoftwarePackageBytes: number | null;
  uploadRetentionDays: number | null;
  updatedBy?: string | null;
  updatedAt?: Date | null;
}

export const NO_TENANT_SETTINGS: TenantSettings = { maxArtefactUploadBytes: null, maxSoftwarePackageBytes: null, uploadRetentionDays: null };

/** The JSON field ↔ column ↔ server cap, in one place. */
export const TENANT_SETTING_FIELDS = {
  max_artefact_upload_bytes: { key: 'maxArtefactUploadBytes', cap: 'artefactUploadMaxBytes' },
  max_software_package_bytes: { key: 'maxSoftwarePackageBytes', cap: 'softwarePackageMaxBytes' },
  upload_retention_days: { key: 'uploadRetentionDays', cap: 'artefactRetentionDays' },
} as const;
export type TenantSettingField = keyof typeof TENANT_SETTING_FIELDS;

const lower = (cap: number, v: number | null): number => (v !== null && Number.isSafeInteger(v) && v > 0 ? Math.min(cap, v) : cap);

/** What is in force for the tenant: each tenant value can only lower its cap. */
export function effectiveLimits(caps: ServerCaps, s: TenantSettings | null): ServerCaps {
  const t = s ?? NO_TENANT_SETTINGS;
  return {
    artefactUploadMaxBytes: lower(caps.artefactUploadMaxBytes, t.maxArtefactUploadBytes),
    softwarePackageMaxBytes: lower(caps.softwarePackageMaxBytes, t.maxSoftwarePackageBytes),
    artefactRetentionDays: lower(caps.artefactRetentionDays, t.uploadRetentionDays),
  };
}

/**
 * Validate an update body against the server caps. Only the three fields;
 * each a positive integer no larger than its cap, or null (back to the
 * server value). Absent fields keep their current value.
 */
export function parseSettingsUpdate(body: unknown, caps: ServerCaps, current: TenantSettings | null):
  { settings: TenantSettings } | { errors: string[] } {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return { errors: ['the body must be a JSON object'] };
  const errors: string[] = [];
  const next: TenantSettings = { ...(current ?? NO_TENANT_SETTINGS) };
  const entries = Object.entries(body as Record<string, unknown>);
  if (!entries.length) errors.push(`set at least one of ${Object.keys(TENANT_SETTING_FIELDS).join(', ')}`);
  for (const [field, raw] of entries) {
    const spec = (TENANT_SETTING_FIELDS as Record<string, { key: keyof TenantSettings; cap: keyof ServerCaps }>)[field];
    if (!spec) {
      errors.push(`unknown field '${field.slice(0, 64)}'`);
      continue;
    }
    if (raw === null) {
      (next as any)[spec.key] = null;
      continue;
    }
    const cap = caps[spec.cap];
    if (typeof raw !== 'number' || !Number.isSafeInteger(raw) || raw < 1) {
      errors.push(`${field} must be a positive integer or null`);
    } else if (raw > cap) {
      errors.push(`${field} may only lower the server limit (${cap}); ${raw} is above it`);
    } else {
      (next as any)[spec.key] = raw;
    }
  }
  return errors.length ? { errors } : { settings: next };
}

/** A row of agent_tenant_settings as raw SQL returns it. */
export function toTenantSettings(r: any): TenantSettings | null {
  if (!r) return null;
  const n = (v: unknown) => (v === null || v === undefined ? null : Number(v));
  return {
    maxArtefactUploadBytes: n(r.max_artefact_upload_bytes),
    maxSoftwarePackageBytes: n(r.max_software_package_bytes),
    uploadRetentionDays: n(r.upload_retention_days),
    updatedBy: r.updated_by ?? null,
    updatedAt: r.updated_at ? new Date(r.updated_at) : null,
  };
}

/** The admin API shape. */
export function settingsView(caps: ServerCaps, s: TenantSettings | null) {
  const t = s ?? NO_TENANT_SETTINGS;
  const eff = effectiveLimits(caps, s);
  return {
    settings: {
      max_artefact_upload_bytes: t.maxArtefactUploadBytes,
      max_software_package_bytes: t.maxSoftwarePackageBytes,
      upload_retention_days: t.uploadRetentionDays,
    },
    server_limits: {
      max_artefact_upload_bytes: caps.artefactUploadMaxBytes,
      max_software_package_bytes: caps.softwarePackageMaxBytes,
      upload_retention_days: caps.artefactRetentionDays,
    },
    effective: {
      max_artefact_upload_bytes: eff.artefactUploadMaxBytes,
      max_software_package_bytes: eff.softwarePackageMaxBytes,
      upload_retention_days: eff.artefactRetentionDays,
    },
    updated_by: t.updatedBy ?? null,
    updated_at: t.updatedAt ?? null,
  };
}

// ── SQL (every statement filters on tenant_id = $1; RLS forces it too) ──────

const COLUMNS = 'tenant_id, max_artefact_upload_bytes, max_software_package_bytes, upload_retention_days, updated_by, updated_at';

export const TENANT_SETTINGS_SQL = `SELECT ${COLUMNS} FROM agent_tenant_settings WHERE tenant_id = $1`;

/** The same row, locked for a read-modify-write update. */
export const LOCK_TENANT_SETTINGS_SQL = `${TENANT_SETTINGS_SQL} FOR UPDATE`;

/** Insert or replace ($1 tenant, $2 upload bytes, $3 package bytes, $4 retention days, $5 actor). */
export const UPSERT_TENANT_SETTINGS_SQL = `
  INSERT INTO agent_tenant_settings (tenant_id, max_artefact_upload_bytes, max_software_package_bytes, upload_retention_days, updated_by)
  VALUES ($1, $2, $3, $4, $5)
  ON CONFLICT (tenant_id) DO UPDATE
     SET max_artefact_upload_bytes = EXCLUDED.max_artefact_upload_bytes,
         max_software_package_bytes = EXCLUDED.max_software_package_bytes,
         upload_retention_days = EXCLUDED.upload_retention_days,
         updated_by = EXCLUDED.updated_by, updated_at = now()
  RETURNING ${COLUMNS}`;

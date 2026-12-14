/**
 * Server-side checks of an agent `inventory_snapshot` part
 * (docs/agent/CONTRACTS.md "Software inventory snapshot"). Dependency-free so
 * the agent-control event path can call it while validating a batch.
 */
export interface SnapshotPart {
  snapshotId: string;
  part: number;
  parts: number;
  rowCount: number;
  collectedAt: string;
  digest: string | null;
  complete: boolean;
  os: Record<string, string>;
  rows: Record<string, string>[];
  errors: string[];
}

export const ROW_KEYS = new Set(['source', 'name', 'version', 'epoch', 'arch', 'publisher', 'source_name', 'source_version',
  'purl', 'product_code', 'bundle_id', 'build', 'scope', 'path', 'install_date']);
export const OS_KEYS = new Set(['platform', 'name', 'distro_id', 'distro_like', 'version_id', 'codename', 'build', 'ubr',
  'display_version', 'edition', 'installation_type', 'arch', 'kernel']);
export const ROW_SOURCES = new Set(['dpkg', 'rpm', 'windows_registry', 'windows_kb', 'macos_app']);
const MAX_ROWS_PER_PART = 5000;
const MAX_VALUE = 512;

const isObj = (v: unknown): v is Record<string, any> => typeof v === 'object' && v !== null && !Array.isArray(v);

function strings(o: Record<string, any>, keys: Set<string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(o)) {
    if (keys.has(k) && typeof v === 'string' && v !== '') out[k] = v.slice(0, MAX_VALUE);
  }
  return out;
}

/** The part, or a reason it is refused. */
export function parseSnapshotPart(raw: unknown): SnapshotPart | string {
  if (!isObj(raw)) return 'inventory_snapshot requires raw_event';
  if (raw.inventory_snapshot !== true || raw.table !== 'software') return 'inventory_snapshot raw_event must have inventory_snapshot: true and table: software';
  const id = raw.snapshot_id;
  if (typeof id !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(id)) return 'inventory_snapshot snapshot_id is invalid';
  const part = Number(raw.part);
  const parts = Number(raw.parts);
  if (!Number.isInteger(part) || !Number.isInteger(parts) || part < 1 || parts < 1 || part > parts || parts > 1000) {
    return 'inventory_snapshot part/parts are invalid';
  }
  const at = typeof raw.collected_at === 'string' ? Date.parse(raw.collected_at) : NaN;
  if (Number.isNaN(at)) return 'inventory_snapshot collected_at is invalid';
  if (!Array.isArray(raw.rows) || raw.rows.length > MAX_ROWS_PER_PART) return 'inventory_snapshot rows must be an array of at most 5000 rows';
  if (!isObj(raw.os)) return 'inventory_snapshot os is required';
  const rows: Record<string, string>[] = [];
  for (const r of raw.rows) {
    if (!isObj(r)) return 'inventory_snapshot rows must be objects';
    const row = strings(r, ROW_KEYS);
    if (!row.name || !ROW_SOURCES.has(row.source)) continue; // unknown source: skipped, never guessed
    rows.push(row);
  }
  const rowCount = Number(raw.row_count);
  return {
    snapshotId: id, part, parts, rowCount: Number.isInteger(rowCount) && rowCount >= 0 ? rowCount : rows.length,
    collectedAt: new Date(at).toISOString(),
    digest: typeof raw.digest === 'string' && /^[0-9a-f]{64}$/.test(raw.digest) ? raw.digest : null,
    complete: raw.complete !== false,
    os: strings(raw.os, OS_KEYS),
    rows,
    errors: Array.isArray(raw.errors) ? raw.errors.filter((e: unknown) => typeof e === 'string').slice(0, 20).map((e: string) => e.slice(0, 512)) : [],
  };
}

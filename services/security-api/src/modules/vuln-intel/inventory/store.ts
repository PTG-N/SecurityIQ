/**
 * Stores `inventory_snapshot` parts (in the agent event transaction, tenant
 * bound) and assembles a device's snapshot once all of its parts arrived.
 * The assembled snapshot replaces the device's inventory only when it was
 * collected later than the stored one. The matcher picks it up from there
 * (vuln_device_inventory.snapshot_id <> matched_snapshot_id).
 *
 * Parts of snapshots that never complete are dropped after two days.
 */
import { EntityManager } from 'typeorm';
import { SnapshotPart } from './snapshot';

export interface StoredPart {
  part: SnapshotPart;
  hostname: string | null;
  agentVersion: string | null;
}

export async function storeSnapshotParts(
  m: EntityManager, tenantId: string, deviceId: string, parts: StoredPart[],
): Promise<{ assembled: string[] }> {
  if (!parts.length) return { assembled: [] };
  // One writer per device at a time, so two batches carrying different parts
  // of one snapshot cannot both miss the "all parts arrived" moment.
  await m.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`vuln-inventory/${tenantId}/${deviceId}`]);
  for (const { part: p, hostname, agentVersion } of parts) {
    await m.query(
      `INSERT INTO vuln_inventory_part (tenant_id, device_id, snapshot_id, part, parts, collected_at, hostname, agent_version, body)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)
       ON CONFLICT (tenant_id, device_id, snapshot_id, part) DO NOTHING`,
      [tenantId, deviceId, p.snapshotId, p.part, p.parts, p.collectedAt, hostname, agentVersion,
        JSON.stringify({ os: p.os, rows: p.rows, complete: p.complete, errors: p.errors, digest: p.digest, row_count: p.rowCount })]);
  }
  const assembled: string[] = [];
  for (const id of [...new Set(parts.map((x) => x.part.snapshotId))]) {
    const stored: any[] = await m.query(
      `SELECT part, parts, collected_at, hostname, agent_version, body FROM vuln_inventory_part
        WHERE tenant_id = $1 AND device_id = $2 AND snapshot_id = $3 ORDER BY part`, [tenantId, deviceId, id]);
    const total = Number(stored[0]?.parts);
    if (!stored.length || stored.length !== total || stored.some((s, i) => Number(s.parts) !== total || Number(s.part) !== i + 1)) continue;
    const first = stored[0];
    const rows = stored.flatMap((s) => (Array.isArray(s.body?.rows) ? s.body.rows : []));
    const complete = stored.every((s) => s.body?.complete !== false) && rows.length === Number(first.body?.row_count ?? rows.length);
    const errors = [...new Set(stored.flatMap((s) => (Array.isArray(s.body?.errors) ? s.body.errors : [])))];
    if (rows.length !== Number(first.body?.row_count ?? rows.length)) errors.push(`expected ${first.body?.row_count} rows, assembled ${rows.length}`);
    await m.query(
      `INSERT INTO vuln_device_inventory (tenant_id, device_id, hostname, agent_version, snapshot_id, collected_at, received_at,
                                          platform, os, rows, row_count, digest, complete, errors)
       VALUES ($1, $2, $3, $4, $5, $6, now(), $7, $8::jsonb, $9::jsonb, $10, $11, $12, $13::jsonb)
       ON CONFLICT (tenant_id, device_id) DO UPDATE SET
         hostname = EXCLUDED.hostname, agent_version = EXCLUDED.agent_version, snapshot_id = EXCLUDED.snapshot_id,
         collected_at = EXCLUDED.collected_at, received_at = now(), platform = EXCLUDED.platform, os = EXCLUDED.os,
         rows = EXCLUDED.rows, row_count = EXCLUDED.row_count, digest = EXCLUDED.digest, complete = EXCLUDED.complete,
         errors = EXCLUDED.errors
       WHERE vuln_device_inventory.collected_at < EXCLUDED.collected_at`,
      [tenantId, deviceId, first.hostname, first.agent_version, id, first.collected_at,
        first.body?.os?.platform ?? null, JSON.stringify(first.body?.os ?? {}), JSON.stringify(rows), rows.length,
        first.body?.digest ?? null, complete, JSON.stringify(errors)]);
    await m.query('DELETE FROM vuln_inventory_part WHERE tenant_id = $1 AND device_id = $2 AND snapshot_id = $3', [tenantId, deviceId, id]);
    assembled.push(id);
  }
  await m.query(`DELETE FROM vuln_inventory_part WHERE tenant_id = $1 AND device_id = $2 AND received_at < now() - interval '2 days'`,
    [tenantId, deviceId]);
  return { assembled };
}

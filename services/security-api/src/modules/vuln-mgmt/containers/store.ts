/**
 * Stores `container_inventory` parts inside the agent event transaction
 * (tenant bound). Parts for a scan that is not this device's, or that was
 * cancelled or finished, are dropped: they cannot reopen it. Matching runs
 * later (ContainersService.process), never in the upload path.
 */
import { EntityManager } from 'typeorm';
import { ContainerPart } from './inventory';
import { sq } from '../sql-rows';

export async function storeContainerParts(m: EntityManager, tenantId: string, deviceId: string, parts: ContainerPart[]): Promise<{ stored: number; dropped: number }> {
  let stored = 0;
  let dropped = 0;
  const open = new Map<string, boolean>();
  for (const p of parts) {
    if (!open.has(p.scanKey)) {
      const [s] = await sq(m, `SELECT status FROM container_scan WHERE tenant_id = $1 AND scan_key = $2 AND device_id = $3`, [tenantId, p.scanKey, deviceId]);
      open.set(p.scanKey, !!s && (s.status === 'queued' || s.status === 'collecting'));
    }
    if (!open.get(p.scanKey)) { dropped++; continue; }
    const imageId = p.kind === 'image' ? p.imageId : 'summary';
    const part = p.kind === 'image' ? p.part : 1;
    const total = p.kind === 'image' ? p.parts : 1;
    await sq(m, 
      `INSERT INTO container_image_part (tenant_id, scan_key, device_id, image_id, part, parts, body) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)
       ON CONFLICT DO NOTHING`, [tenantId, p.scanKey, deviceId, imageId, part, total, JSON.stringify(p.body)]);
    stored++;
  }
  for (const [key, ok] of open) {
    if (ok) await sq(m, `UPDATE container_scan SET status = 'collecting', updated_at = now() WHERE tenant_id = $1 AND scan_key = $2 AND status = 'queued'`, [tenantId, key]);
  }
  return { stored, dropped };
}

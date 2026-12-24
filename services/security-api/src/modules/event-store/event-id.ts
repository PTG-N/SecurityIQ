import { createHash } from 'node:crypto';

/**
 * Deterministic id of an agent event: the same in PostgreSQL security_event
 * and ClickHouse siq.events, so evidence references (detections, alerts,
 * incidents) resolve in either store. UUID layout (version 8) from
 * SHA-256("siq-event|" + tenant + "|" + event_key). services/ingest
 * (internal/envelope.EventID) has the same function and test vector.
 */
export function eventId(tenantId: string, eventKey: string): string {
  const h = createHash('sha256').update(`siq-event|${tenantId}|${eventKey}`).digest().subarray(0, 16);
  h[6] = (h[6] & 0x0f) | 0x80;
  h[8] = (h[8] & 0x3f) | 0x80;
  const x = h.toString('hex');
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20, 32)}`;
}

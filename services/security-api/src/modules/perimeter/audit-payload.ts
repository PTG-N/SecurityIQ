import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';

/**
 * Append an audit record whose payload is plain JSON. The hash chain is
 * computed over the payload as given and verified over the payload as
 * stored: a key whose value is `undefined` is in the first and not in the
 * second, and breaks the chain. So the payload is passed through JSON
 * before it is hashed.
 */
export function auditAppend(audit: AuditService, m: EntityManager, entry: Parameters<AuditService['append']>[1]) {
  const payload = entry.payload === undefined ? undefined : JSON.parse(JSON.stringify(entry.payload));
  return audit.append(m, { ...entry, ...(payload === undefined ? {} : { payload }) });
}

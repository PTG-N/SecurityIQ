/**
 * Decision 10, server side: automatic quarantine.
 *
 * The agent reports every automatic quarantine (and every refused attempt)
 * as a `response_action` event with top-level `automatic: true` and
 * `command_id` `auto-<id>` (docs/agent/CONTRACTS.md "Automatic response
 * actions"; Go events.AutoCommandPrefix). Validation lives in wire/events.ts;
 * this file maps a validated automatic QUARANTINE_FILE event onto an
 * `agent_auto_quarantine` row, holds the SQL, and validates the policy keys
 * `prevent.auto_quarantine.*` before a policy is signed.
 *
 * Dependency-free (for the self-check).
 */
import type { WireEvent } from './events';

export const AUTO_COMMAND_PREFIX = 'auto-';
/** Same as the agent catalogue's catalog_id kind: RESTORE_FILE.quarantineId must pass it. */
export const QUARANTINE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);

function isObj(v: unknown): v is Record<string, any> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}
function text(v: unknown, max: number): string | null {
  return typeof v === 'string' && v !== '' ? v.slice(0, max) : null;
}

/** True for an event the agent marks as taken by itself (top-level `automatic: true`). */
export function isAutomatic(e: WireEvent): boolean {
  return e.automatic === true;
}

/**
 * Extra rules for automatic events, on top of the Go Validate mirror:
 * - `automatic` must be a boolean when present;
 * - only `response_action` may be automatic, with `command_id` `auto-<id>`;
 * - `auto-` is reserved: a non-automatic response_action may not use it;
 * - an automatic QUARANTINE_FILE that says `quarantined` must name a
 *   quarantine id RESTORE_FILE can take (else it could never be restored).
 */
export function validateAutomatic(e: Record<string, any>): string[] {
  const errs: string[] = [];
  if (e.automatic !== undefined && e.automatic !== null && typeof e.automatic !== 'boolean') errs.push('automatic must be a boolean');
  const cmd = typeof e.command_id === 'string' ? e.command_id : '';
  if (e.automatic === true) {
    if (e.event_type !== 'response_action') errs.push('only response_action events may be automatic');
    if (!cmd.startsWith(AUTO_COMMAND_PREFIX) || cmd.length === AUTO_COMMAND_PREFIX.length) {
      errs.push(`automatic response_action events must carry command_id ${AUTO_COMMAND_PREFIX}<id>`);
    }
    const raw = isObj(e.raw_event) ? e.raw_event : {};
    if (e.event_type === 'response_action' && raw.action === 'QUARANTINE_FILE' && e.response_status === 'quarantined') {
      if (typeof raw.quarantine_id !== 'string' || !QUARANTINE_ID_RE.test(raw.quarantine_id)) {
        errs.push('an automatic quarantine must carry raw_event.quarantine_id');
      }
    }
  } else if (e.event_type === 'response_action' && cmd.startsWith(AUTO_COMMAND_PREFIX)) {
    errs.push(`command_id ${AUTO_COMMAND_PREFIX}... is reserved for automatic actions`);
  }
  return errs;
}

/**
 * The agent_auto_quarantine row for a VALIDATED automatic event, or null
 * when the event is not an automatic QUARANTINE_FILE (another automatic
 * action type is stored in security_event only).
 */
export function toAutoQuarantineRow(e: WireEvent, tenantId: string): Record<string, unknown> | null {
  if (!isAutomatic(e) || e.event_type !== 'response_action') return null;
  const raw = isObj(e.raw_event) ? e.raw_event : {};
  if (raw.action !== 'QUARANTINE_FILE') return null;
  const file = isObj(e.file) ? e.file : {};
  const quarantined = e.response_status === 'quarantined' && typeof raw.quarantine_id === 'string' && QUARANTINE_ID_RE.test(raw.quarantine_id);
  const hash = [file.file_hash, raw.sha256].find((h) => typeof h === 'string' && SHA256_RE.test(h)) ?? null;
  const size = Number(file.file_size);
  const sev = typeof raw.detection_severity === 'string' && SEVERITIES.has(raw.detection_severity) ? raw.detection_severity
    : SEVERITIES.has(String(e.severity)) ? String(e.severity) : null;
  const rule = isObj(e.rule) ? e.rule : {};
  return {
    tenant_id: tenantId,
    device_id: e.device_id,
    event_key: e.event_key,
    outcome: quarantined ? 'quarantined' : 'failed',
    quarantine_id: quarantined ? raw.quarantine_id : null,
    file_path: text(file.file_path, 32768),
    file_hash: hash,
    file_size: Number.isSafeInteger(size) && size >= 0 && file.file_size !== undefined ? size : null,
    detection: text(raw.detection, 256) ?? text(rule.rule_id, 256),
    detection_severity: sev,
    detected_by: text(raw.detected_by, 64),
    detection_event_key: text(raw.detection_event_key, 256),
    error: quarantined ? null : (text(raw.error, 4096) ?? (e.response_status === 'failed' ? 'failed' : `response_status ${String(e.response_status ?? '')}`.slice(0, 4096))),
    hostname: text(e.hostname, 256),
    occurred_at: e.occurred_at,
  };
}

export const AUTO_QUARANTINE_COLUMNS = [
  'tenant_id', 'device_id', 'event_key', 'outcome', 'quarantine_id', 'file_path', 'file_hash', 'file_size',
  'detection', 'detection_severity', 'detected_by', 'detection_event_key', 'error', 'hostname', 'occurred_at',
] as const;

/** One row; a re-sent event (same event_key) or a repeated quarantine id is ignored. Params in AUTO_QUARANTINE_COLUMNS order. */
export const INSERT_AUTO_QUARANTINE_SQL = `
  INSERT INTO agent_auto_quarantine (${AUTO_QUARANTINE_COLUMNS.join(', ')})
  VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8::bigint, $9, $10, $11, $12, $13, $14, $15::timestamptz)
  ON CONFLICT DO NOTHING`;

/**
 * The restore state of each item: the newest RESTORE_FILE command for its
 * quarantine id on that device (any path: this restore route or a reversal
 * of a manual QUARANTINE_FILE).
 */
const RESTORE_JOIN = `
  LEFT JOIN LATERAL (
    SELECT c.id, c.status, c.issued_by, c.issued_at, c.finished_at
      FROM agent_command c
     WHERE c.tenant_id = q.tenant_id AND c.device_id = q.device_id AND c.type = 'RESTORE_FILE'
       AND c.params ->> 'quarantineId' = q.quarantine_id
     ORDER BY c.issued_at DESC LIMIT 1) r ON q.quarantine_id IS NOT NULL`;

const LIST_COLUMNS = `q.id, q.device_id, q.event_key, q.outcome, q.quarantine_id, q.file_path, q.file_hash, q.file_size,
  q.detection, q.detection_severity, q.detected_by, q.detection_event_key, q.error, q.hostname, q.occurred_at, q.received_at,
  r.id AS restore_command_id, r.status AS restore_status, r.issued_by AS restore_issued_by, r.issued_at AS restore_issued_at,
  r.finished_at AS restore_finished_at`;

/**
 * $1 tenant, $2 device ('' = all), $3 outcome ('' = all), $4 search text
 * ('' = none; matched in file path, hash, detection, hostname), $5 limit,
 * $6 offset. Newest first, with a window total.
 */
export const LIST_AUTO_QUARANTINE_SQL = `
  SELECT ${LIST_COLUMNS}, count(*) OVER () AS total
    FROM agent_auto_quarantine q ${RESTORE_JOIN}
   WHERE q.tenant_id = $1
     AND ($2::text = '' OR q.device_id = $2::text)
     AND ($3::text = '' OR q.outcome = $3::text)
     AND ($4::text = '' OR strpos(lower(coalesce(q.file_path, '') || ' ' || coalesce(q.file_hash, '') || ' '
          || coalesce(q.detection, '') || ' ' || coalesce(q.hostname, '')), lower($4::text)) > 0)
   ORDER BY q.occurred_at DESC, q.id
   LIMIT $5 OFFSET $6`;

/** $1 tenant, $2 device, $3 quarantine id. */
export const AUTO_QUARANTINE_ITEM_SQL = `
  SELECT ${LIST_COLUMNS} FROM agent_auto_quarantine q ${RESTORE_JOIN}
   WHERE q.tenant_id = $1 AND q.device_id = $2 AND q.quarantine_id = $3`;

/** $1 tenant, $2 device, $3 quarantine id: a RESTORE_FILE for it that is open or succeeded. */
export const OPEN_OR_DONE_RESTORE_SQL = `
  SELECT id, status FROM agent_command
   WHERE tenant_id = $1 AND device_id = $2 AND type = 'RESTORE_FILE' AND params ->> 'quarantineId' = $3
     AND status IN ('queued', 'delivered', 'accepted', 'succeeded')
   LIMIT 1`;

export function autoQuarantineView(r: Record<string, any>) {
  return {
    id: r.id, device_id: r.device_id, event_key: r.event_key, automatic: true,
    outcome: r.outcome, quarantine_id: r.quarantine_id ?? null,
    file: { path: r.file_path ?? null, sha256: r.file_hash ?? null, size: r.file_size === null || r.file_size === undefined ? null : Number(r.file_size) },
    detection: { name: r.detection ?? null, severity: r.detection_severity ?? null, module: r.detected_by ?? null, event_key: r.detection_event_key ?? null },
    error: r.error ?? null, hostname: r.hostname ?? null, occurred_at: r.occurred_at, received_at: r.received_at,
    restore: r.restore_command_id ? {
      command_id: r.restore_command_id, status: r.restore_status, issued_by: r.restore_issued_by,
      issued_at: r.restore_issued_at, finished_at: r.restore_finished_at ?? null,
    } : null,
    // Restorable now: quarantined, and no RESTORE_FILE open or succeeded.
    restorable: r.outcome === 'quarantined' && !['queued', 'delivered', 'accepted', 'succeeded'].includes(r.restore_status),
  };
}

// ── Policy keys: prevent.auto_quarantine (decision 10) ──────────────────────

/**
 * Mirrors prevent's AutoQuarantinePolicy.validate (Go,
 * internal/modules/prevent/autoquarantine.go; CONTRACTS.md "prevent"):
 * min_severity high or critical; max_per_hour 0..1000 (0 = the agent's
 * default, 20). Detection.Validate on the agent acts only on high and
 * critical detections.
 */
export const AUTO_QUARANTINE_SEVERITIES = ['high', 'critical'];
export const AUTO_QUARANTINE_MAX_PER_HOUR = 1000;
const AUTO_QUARANTINE_KEYS = ['enabled', 'min_severity', 'max_per_hour', 'include_archives'];

/**
 * Errors for `prevent.auto_quarantine` in a prevent section; [] when absent
 * or fine. Unknown keys are refused (a typo such as `enable` would silently
 * leave automatic quarantine off), `enabled` and `include_archives` must be
 * booleans, `min_severity` high or critical, `max_per_hour` an integer
 * 0..1000. A null value is the agent's default, as in Go.
 */
export function checkAutoQuarantinePolicy(prevent: unknown): string[] {
  if (!isObj(prevent) || !('auto_quarantine' in prevent)) return [];
  const aq = prevent.auto_quarantine;
  if (aq === null) return [];
  if (!isObj(aq)) return ['prevent.auto_quarantine must be an object'];
  const errs: string[] = [];
  const set = (k: string) => aq[k] !== undefined && aq[k] !== null;
  for (const k of Object.keys(aq)) {
    if (!AUTO_QUARANTINE_KEYS.includes(k)) errs.push(`prevent.auto_quarantine.${k.slice(0, 64)} is not a known key (${AUTO_QUARANTINE_KEYS.join(', ')})`);
  }
  for (const k of ['enabled', 'include_archives']) {
    if (set(k) && typeof aq[k] !== 'boolean') errs.push(`prevent.auto_quarantine.${k} must be true or false`);
  }
  if (set('min_severity') && !AUTO_QUARANTINE_SEVERITIES.includes(aq.min_severity)) {
    errs.push(`prevent.auto_quarantine.min_severity must be one of ${AUTO_QUARANTINE_SEVERITIES.join(', ')}`);
  }
  if (set('max_per_hour')
    && !(typeof aq.max_per_hour === 'number' && Number.isInteger(aq.max_per_hour) && aq.max_per_hour >= 0 && aq.max_per_hour <= AUTO_QUARANTINE_MAX_PER_HOUR)) {
    errs.push(`prevent.auto_quarantine.max_per_hour must be an integer from 0 to ${AUTO_QUARANTINE_MAX_PER_HOUR} (0 = the agent default, 20)`);
  }
  return errs;
}

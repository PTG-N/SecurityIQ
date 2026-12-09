/**
 * Posture reports over the authenticated agent route (SR-01):
 * `POST /api/v1/agent-control/posture`, body `{device_id, reports: Report[]}`
 * exactly as the agent sends to the v1 path today, answer
 * `{accepted, message}`. The tenant and the device come from the
 * authenticated request, never from the body: `device_id` (batch and every
 * report) must BE the authenticated device.
 *
 * Dependency-free: the shape checks here, the writes in AgentPostureService.
 */
import { validHostname } from './hostname';

/** Largest posture batch body (the documented agent JSON limit, 5 MiB). */
export const POSTURE_MAX_BYTES = 5 * 1024 * 1024;
export const POSTURE_MAX_REPORTS = 20;
export const POSTURE_MAX_RULE_RESULTS = 5000;
const PLATFORMS = ['windows', 'darwin', 'linux'];
const RULE_STATES = ['pass', 'fail', 'error', 'not_applicable'];

export interface PostureBatchRefusal {
  status: number;
  reason: string;
}

export interface ParsedPostureBatch {
  /** Reports that passed the checks, in order. */
  reports: any[];
  /** Why each refused report was refused (index: reason). */
  refused: string[];
}

const str = (v: unknown, max: number) => typeof v === 'string' && v.length > 0 && v.length <= max;

/** Check one report; null when acceptable. */
export function checkPostureReport(r: any, deviceId: string): string | null {
  if (!r || typeof r !== 'object' || Array.isArray(r)) return 'not an object';
  if (r.device_id !== deviceId) return 'device_id is not the authenticated device';
  if (!validHostname(r.hostname)) return 'hostname has characters outside [A-Za-z0-9._-] or is too long';
  if (!PLATFORMS.includes(r.platform)) return 'platform must be windows, darwin or linux';
  if (!str(r.agent_version, 64) || !str(r.schema_version, 32)) return 'agent_version and schema_version are required';
  if (typeof r.collected_at !== 'string' || !Number.isFinite(Date.parse(r.collected_at))) return 'collected_at is not a timestamp';
  if (r.tenant_id !== undefined && r.tenant_id !== null && typeof r.tenant_id !== 'string') return 'tenant_id is not a string';
  const tables = r.snapshot?.tables;
  if (tables !== undefined && (typeof tables !== 'object' || tables === null || Array.isArray(tables))) return 'snapshot.tables is not an object';
  const results = r.rule_results ?? [];
  if (!Array.isArray(results) || results.length > POSTURE_MAX_RULE_RESULTS) return `rule_results must be an array of at most ${POSTURE_MAX_RULE_RESULTS}`;
  for (const x of results) {
    if (!x || typeof x !== 'object' || !str(x.rule_id, 128) || !RULE_STATES.includes(x.state)
      || !Number.isFinite(Date.parse(String(x.evaluated_at)))) return 'a rule result is malformed';
  }
  return null;
}

/**
 * The batch: an object whose device_id is the authenticated device, with
 * 1..POSTURE_MAX_REPORTS reports. A batch naming another device is refused
 * whole (403); malformed reports are skipped and reported.
 */
export function parsePostureBatch(body: unknown, deviceId: string): ParsedPostureBatch | PostureBatchRefusal {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return { status: 400, reason: 'The body must be {device_id, reports}.' };
  const b = body as { device_id?: unknown; reports?: unknown };
  if (b.device_id !== deviceId) return { status: 403, reason: 'device_id is not the authenticated device.' };
  if (!Array.isArray(b.reports) || b.reports.length === 0) return { status: 400, reason: 'reports must be a non-empty array.' };
  if (b.reports.length > POSTURE_MAX_REPORTS) return { status: 413, reason: `At most ${POSTURE_MAX_REPORTS} reports per batch.` };
  // Any report about another device: the whole batch is refused (forgery, not a malformed report).
  if (b.reports.some((r: any) => !r || typeof r !== 'object' || r.device_id !== deviceId)) {
    return { status: 403, reason: 'Every report must be about the authenticated device.' };
  }
  const reports: any[] = [];
  const refused: string[] = [];
  b.reports.forEach((r, i) => {
    const bad = checkPostureReport(r, deviceId);
    if (bad) refused.push(`report ${i}: ${bad}`);
    else reports.push(r);
  });
  return { reports, refused };
}

export function isPostureRefusal(v: ParsedPostureBatch | PostureBatchRefusal): v is PostureBatchRefusal {
  return (v as PostureBatchRefusal).status !== undefined;
}

'use client';

import { api } from '@/lib/api';

/** Detection content (decision 17, SME EDR-02 / NFR-11; docs/agent/DETECTION-CONTENT.md 5.1). */
export const DETECTION_CONTENT = '/api/v1/detection-content';

export const TACTICS = ['reconnaissance', 'resource_development', 'initial_access', 'execution', 'persistence', 'privilege_escalation',
  'defense_evasion', 'credential_access', 'discovery', 'lateral_movement', 'collection', 'command_and_control', 'exfiltration', 'impact'] as const;
export const tacticLabel = (t: string) => t.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());

export type Lifecycle = 'draft' | 'shadow' | 'active' | 'deprecated';
export interface RuleItem {
  id: string; title: string; description: string; version: number; platforms: string[]; tactic: string; technique: string; technique_name: string;
  severity: 'critical' | 'high' | 'medium' | 'low'; confidence: number; type: 'atomic' | 'threshold' | 'sequence'; event_types: string[];
  lifecycle: Lifecycle; approved_by: string | null; lifecycle_changed_at: string | null;
  test: { status: 'passed' | 'failed'; cases: number; failures: string[] };
  hits_7d: { active: number; shadow: number; suppressed: number; devices: number; last_hit_at: string | null };
  fp_28d: { dispositioned: number; false_positives: number; rate: number | null };
  exceptions: number; pending_request: { id: string; requested_by: string; requested_at: string } | null; supersedes: string[];
}
export interface ShadowMetrics {
  hits: number; devices: number; dispositioned: number; false_positives: number; true_positives: number; fp_rate: number | null;
  threshold: number; sample_sufficient: boolean; min_sample: number;
}
export interface RuleDetail extends RuleItem {
  definition: Record<string, unknown>; falsepositives: string[]; test_cases: { fire: string[]; benign: string[] };
  shadow_metrics: ShadowMetrics; exceptions_list?: never;
  recent_hits: Hit[]; requests: LifecycleRequest[];
}
export interface Hit {
  id: string; rule_id: string; device_id: string; source: 'agent' | 'server'; lifecycle: 'shadow' | 'active';
  outcome: 'raised' | 'shadow' | 'suppressed' | 'generation_off'; occurred_at: string; latency_ms: number | null; risk_score: number | null;
  alert_id: string | null; exception_id: string | null; evidence: Record<string, unknown>; disposition?: string | null;
}
export interface LifecycleRequest {
  id: string; rule_id: string; title?: string | null; reason: string; requested_by: string; requested_at: string; status: string;
  decided_by: string | null; decided_at: string | null; decision_note: string | null; small_sample: boolean; metrics: ShadowMetrics | null;
}
export interface DetException {
  id: string; rule_id: string; field: string; op: string; value: string; reason: string; expires_at: string; created_by: string; created_at: string;
  revoked_by: string | null; revoked_at: string | null; active: boolean;
}
export interface CoverageCell { tactic: string; technique: string; name: string; state: 'active_tested' | 'active_untested' | 'shadow' | 'draft_only';
  rules: Array<{ id: string; title: string; lifecycle: Lifecycle; tested: boolean; platforms: string[] }> }
export interface Coverage {
  library_version: string; totals: { techniques: number; active_tested: number; shadow: number; draft_only: number; rules: number };
  tactics: Array<{ tactic: string; techniques: CoverageCell[]; counts: { techniques: number; active_tested: number; shadow: number; rules: number } }>;
}
export interface FpReview {
  weeks: number; target: number; overall: { dispositioned: number; false_positives: number; fp_rate: number | null; meets_target: boolean | null };
  items: Array<{ week: string; dispositioned: number; false_positives: number; fp_rate: number | null;
    rules: Array<{ rule_id: string; title: string | null; dispositioned: number; false_positives: number; true_positives: number; benign_positives: number;
      alerts: number; shadow_hits: number; fp_rate: number; over_target: boolean }> }>;
}
export interface ContentAlert {
  id: string; title: string; severity: string; status: string; device_id: string; hostname: string | null; rule_id: string; mitre_technique: string | null;
  mitre_tactic: string | null; confidence: number | null; first_seen_at: string; last_seen_at: string;
  detection_content: { risk_score: number; criticality: string; technique: string; tactic: string; severity: string; confidence: number; first_latency_ms: number; hits?: number } | null;
  disposition: string | null; disposition_by: string | null;
}
export interface ContentDevice {
  device_id: string; hostname: string; platform: string; status: string; last_heartbeat_at: string | null; criticality: 'high' | 'medium' | 'low';
  criticality_set: boolean; ruleset_version: string | null; detect_state: string | null; detect_health: string | null;
}
export interface Simulation {
  id: string; device_id: string; platform: string; label: string; started_at: string; finished_at: string; detected: number; total: number;
  detection_rate: number | null; by_technique: Array<{ technique: string; total: number; detected: number; rate: number }>;
  results: Array<{ id: string; name: string; technique: string; detected: boolean;
    rules: Array<{ rule_id: string; detected: boolean; lifecycle: string | null; outcome: string | null; source: string | null; latency_ms: number | null; alert_latency_ms: number | null }> }>;
  requested_by: string; created_at: string;
}
export interface RuleSets {
  latest: { version: string; rules_active: number; rules_shadow: number; exceptions: number; published_at: string; published_by: string; trigger: string } | null;
  devices: number; devices_current: number; pending_publish: boolean; publishing_available: boolean;
  items: Array<{ version: string; library_version: string; rules_active: number; rules_shadow: number; exceptions: number; size: number; trigger: string;
    reason: string | null; published_by: string; published_at: string }>;
}
export interface ContentStatus {
  library: { loaded: boolean; version: string | null; error: string | null; rules: number; windows: number; linux: number; tests_failing: string[] };
  engine: { backend: string; last_run: { at: string; tookMs: number; error: string | null; hits: number } | null;
    cursors: Array<{ pipeline: string; cursor_at: string; last_run_at: string | null; last_error: string | null; processed: string; hits: string }> };
  ruleset: { latest: RuleSets['latest']; devices: number; devices_current: number; pending_publish: boolean; publishing_available: boolean };
}

const json = (method: string, body: unknown): RequestInit => ({ method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
const qs = (q: Record<string, string | number | undefined>) => {
  const s = Object.entries(q).filter(([, v]) => v !== undefined && v !== '').map(([k, v]) => `${k}=${encodeURIComponent(String(v))}`).join('&');
  return s ? `?${s}` : '';
};

export const detectionContent = {
  status: () => api<ContentStatus>(`${DETECTION_CONTENT}/status`),
  rules: (f: Record<string, string | undefined>) => api<{ library_version: string; total: number; lifecycle_counts: Record<Lifecycle, number>; items: RuleItem[] }>(`${DETECTION_CONTENT}/rules${qs(f)}`),
  rule: (id: string) => api<RuleDetail & { exceptions: DetException[] | number }>(`${DETECTION_CONTENT}/rules/${encodeURIComponent(id)}`),
  transition: (id: string, to: string, reason: string) => api(`${DETECTION_CONTENT}/rules/${encodeURIComponent(id)}/lifecycle`, json('POST', { to, reason })),
  bulk: (ruleIds: string[], to: string, reason: string) => api<{ done: number; refused: number }>(`${DETECTION_CONTENT}/lifecycle/bulk`, json('POST', { rule_ids: ruleIds, to, reason })),
  requests: (status = 'pending') => api<{ items: LifecycleRequest[] }>(`${DETECTION_CONTENT}/lifecycle/requests${qs({ status })}`),
  approve: (id: string, note: string, smallSample: boolean) => api(`${DETECTION_CONTENT}/lifecycle/requests/${id}/approve`, json('POST', { note, small_sample: smallSample })),
  reject: (id: string, note: string) => api(`${DETECTION_CONTENT}/lifecycle/requests/${id}/reject`, json('POST', { note })),
  exceptions: (state = 'active') => api<{ items: DetException[] }>(`${DETECTION_CONTENT}/exceptions${qs({ state })}`),
  addException: (b: { rule_id: string; field: string; op: string; value: string; reason: string; expires_in_days: number }) => api(`${DETECTION_CONTENT}/exceptions`, json('POST', b)),
  revokeException: (id: string, reason: string) => api(`${DETECTION_CONTENT}/exceptions/${id}/revoke`, json('POST', { reason })),
  coverage: () => api<Coverage>(`${DETECTION_CONTENT}/coverage`),
  fpReview: (weeks: number) => api<FpReview>(`${DETECTION_CONTENT}/fp-review${qs({ weeks })}`),
  alerts: () => api<{ items: ContentAlert[] }>(`${DETECTION_CONTENT}/alerts`),
  disposition: (alertId: string, disposition: string) => api(`${DETECTION_CONTENT}/alerts/${alertId}/disposition`, json('POST', { disposition })),
  hits: (f: Record<string, string | undefined>) => api<{ items: Hit[] }>(`${DETECTION_CONTENT}/hits${qs(f)}`),
  hitDisposition: (hitId: string, disposition: string) => api(`${DETECTION_CONTENT}/hits/${hitId}/disposition`, json('POST', { disposition })),
  devices: (q?: string) => api<{ items: ContentDevice[] }>(`${DETECTION_CONTENT}/devices${qs({ q })}`),
  setCriticality: (deviceId: string, criticality: string, reason: string) => api(`${DETECTION_CONTENT}/devices/${encodeURIComponent(deviceId)}/criticality`, json('PUT', { criticality, reason })),
  ruleset: () => api<RuleSets>(`${DETECTION_CONTENT}/ruleset`),
  publish: (reason: string) => api<{ published: boolean; version?: string; reason?: string }>(`${DETECTION_CONTENT}/ruleset/publish`, json('POST', { reason })),
  simulations: () => api<{ items: Simulation[] }>(`${DETECTION_CONTENT}/simulations`),
};

/** Text fields an exception may test (the server refuses others). */
export const EXCEPTION_FIELDS = ['process.parent_name', 'process.parent_path', 'process.process_path', 'process.process_name', 'process.command_line',
  'process.signer', 'user_name', 'file.file_path', 'registry.registry_key', 'registry.registry_value', 'network.domain', 'network.source_ip',
  'network.destination_ip', 'raw.remote_host', 'raw.workstation'] as const;

export const pct = (r: number | null | undefined) => (r === null || r === undefined ? '—' : `${(r * 100).toFixed(1)}%`);

'use client';

import { api } from '@/lib/api';

/** Windows App Control (decision 17, SME EPP-01; docs/agent/APP-CONTROL.md): admin/app-control routes. */
export const APP_CONTROL = '/api/v1/agent-control/admin/app-control';

export type Mode = 'audit' | 'enforce';
export interface PublisherRule {
  id: string; issuer_cn: string; issuer_tbs_sha256: string; publisher_cn: string; product_name?: string; file_name?: string; min_version?: string;
}
export interface HashRule { id: string; sha256: string; sha1?: string; file_name?: string; note?: string }
export interface PathRule { id: string; path: string }
export interface AppControlDocument {
  mode: Mode;
  allow: { publishers: PublisherRule[]; hashes: HashRule[]; paths: PathRule[] };
  deny: { publishers: PublisherRule[]; hashes: HashRule[] };
}
export interface RuleCounts { allow_publishers: number; allow_hashes: number; allow_paths: number; deny_publishers: number; deny_hashes: number }
export interface AppControlPolicy {
  policy_key: string; name: string; description: string; mode: Mode; document: AppControlDocument; policy_version: string;
  section_sha256: string; version: number; updated_by: string; updated_at: string; rule_counts: RuleCounts | null;
}
export interface Compiled { policy_key: string; mode: Mode; policy_version: string; section_sha256: string; base_xml: string; supplemental_xml: string }
export interface AppControlRollout {
  id: string; action: 'apply' | 'remove'; mode: Mode | null; policy_key: string | null; policy_version: number | null; device_group: string | null;
  section_sha256: string | null; target_devices: number; status: 'pending_approval' | 'rejected' | 'dispatched'; reason: string;
  requested_by: string; requested_at: string; approved_by: string | null; decided_at: string | null; decision_note: string | null;
  dispatch_summary: { issued: Array<{ device_id: string; command_id: string }>; refused: Array<{ device_id: string; reason: string }>; redispatch: boolean } | null;
  needs_approval?: boolean;
}
export interface AppControlDevice {
  device_id: string; hostname: string; platform: string; device_group: string | null; last_heartbeat_at: string | null;
  health: { state: string; detail?: string } | null; last_state: string | null; status_at: string | null; applied_sha256: string | null;
  policy_key: string | null; mode: string | null; method: string | null; reason: string | null; restart_required: boolean;
  audits_24h: number; blocks_24h: number;
  expected: { rollout_id: string; action: string; mode: Mode | null; policy_key: string | null; sha256: string | null } | null;
  state: 'in_sync' | 'pending' | 'suspended' | 'failed' | 'refused' | 'rolled_back' | 'lost' | 'removed' | 'not_applied';
}
export interface AppControlEvent {
  event_key: string; occurred_at: string; device_id: string; hostname: string | null; user_name: string | null; response_status: string;
  file_path: string | null; process_path: string | null; process_name: string | null; raw_event: Record<string, any> | null;
  outcome: 'blocked' | 'would_have_been_blocked';
}
export interface Suggestion {
  key: string; kind: 'publisher' | 'hash'; rule: PublisherRule | HashRule; devices: number; events: number; example_paths: string[];
}

const post = (body: unknown): RequestInit => ({ method: 'POST', body: JSON.stringify(body) });
const put = (body: unknown): RequestInit => ({ method: 'PUT', body: JSON.stringify(body) });

export const appControl = {
  policies: () => api<{ items: AppControlPolicy[] }>(`${APP_CONTROL}/policies`).then((r) => r.items),
  savePolicy: (key: string, p: { name?: string; description?: string; document: AppControlDocument }) =>
    api<AppControlPolicy>(`${APP_CONTROL}/policies/${encodeURIComponent(key)}`, put(p)),
  compiled: (key: string) => api<Compiled>(`${APP_CONTROL}/policies/${encodeURIComponent(key)}/compiled`),
  rollouts: () => api<{ items: AppControlRollout[] }>(`${APP_CONTROL}/rollouts`).then((r) => r.items),
  requestRollout: (r: { action: 'apply' | 'remove'; policy_key?: string; device_group?: string | null; reason?: string }) =>
    api<AppControlRollout>(`${APP_CONTROL}/rollouts`, post(r)),
  approve: (id: string, note: string) => api<AppControlRollout>(`${APP_CONTROL}/rollouts/${id}/approve`, post({ note })),
  reject: (id: string, note: string) => api<AppControlRollout>(`${APP_CONTROL}/rollouts/${id}/reject`, post({ note })),
  redispatch: (id: string) => api<AppControlRollout>(`${APP_CONTROL}/rollouts/${id}/dispatch`, post({})),
  devices: () => api<{ items: AppControlDevice[] }>(`${APP_CONTROL}/devices`).then((r) => r.items),
  events: (mode: '' | Mode = '', limit = 200) =>
    api<{ items: AppControlEvent[] }>(`${APP_CONTROL}/events?limit=${limit}${mode ? `&mode=${mode}` : ''}`).then((r) => r.items),
  suggestions: (policyKey: string, days = 14) =>
    api<{ days: number; audit_events: number; items: Suggestion[] }>(`${APP_CONTROL}/suggestions?days=${days}${policyKey ? `&policy_key=${encodeURIComponent(policyKey)}` : ''}`),
  accept: (policyKey: string, keys: string[], days = 14) =>
    api<AppControlPolicy>(`${APP_CONTROL}/policies/${encodeURIComponent(policyKey)}/suggestions/accept`, post({ keys, days })),
};

export const emptyDocument = (): AppControlDocument => ({ mode: 'audit', allow: { publishers: [], hashes: [], paths: [] }, deny: { publishers: [], hashes: [] } });

/** Fill missing lists so the editor can work on any stored document. */
export function normaliseDocument(d: Partial<AppControlDocument> | null | undefined): AppControlDocument {
  const e = emptyDocument();
  return {
    mode: d?.mode === 'enforce' ? 'enforce' : 'audit',
    allow: { publishers: d?.allow?.publishers ?? e.allow.publishers, hashes: d?.allow?.hashes ?? e.allow.hashes, paths: d?.allow?.paths ?? e.allow.paths },
    deny: { publishers: d?.deny?.publishers ?? e.deny.publishers, hashes: d?.deny?.hashes ?? e.deny.hashes },
  };
}

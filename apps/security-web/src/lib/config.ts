'use client';

import { api } from '@/lib/api';

/** Configuration enforcement (decision 14, batch F3): admin/config routes. */
export const CONFIG = '/api/v1/agent-control/admin/config';

export type ConfigMode = 'audit' | 'enforce_once' | 'enforce_continuous';
export interface ConfigParamSpec { name: string; min: number; max: number; default: number }
export interface Remediation {
  id: string; check_id: string; platform: 'windows' | 'linux' | 'darwin'; impact: 'low' | 'high'; report_only?: boolean;
  title: string; params: ConfigParamSpec[];
}
export interface BaselineItem { id: string; mode: ConfigMode; params?: Record<string, number> }
export interface Baseline {
  baseline_key: string; name: string; description: string; version: number; items: BaselineItem[]; digest: string;
  updated_by?: string; updated_at?: string;
}
export interface Assignment {
  device_group: string; baseline_key: string; baseline_version: number; device_count: number; requested_by: string;
  requested_at: string; approved_by: string | null; approved_at: string | null; high_impact: boolean;
  approval: 'not_required' | 'approved' | 'pending_approval';
}
export type ItemStatus = 'compliant' | 'drifted' | 'failed' | 'audit_fail' | 'not_applicable' | 'unsupported' | 'pending';
export interface ComplianceRow {
  device_id: string; hostname: string; platform: string; device_group: string; baseline_key: string; baseline_version: number;
  approval: Assignment['approval']; compliance_percent: number | null; counts: Partial<Record<ItemStatus, number>>; items: number;
  plan: 'none' | 'issue' | 'needs_approval' | null;
}
export interface DeviceItem extends BaselineItem {
  title: string; check_id: string; impact: string; status: ItemStatus;
  last_result: { occurred_at: string; outcome: string; post_check: string | null; reason: string | null } | null;
}
export interface DeviceView {
  device: { device_id: string; hostname: string; platform: string; device_group: string | null };
  baseline: { baseline_key: string; version: number } | null; items: DeviceItem[]; compliance_percent: number | null;
  commands: Array<{ id: string; items: string; status: string; issued_at: string }>;
  plan: { action: string; reason: string } | null;
  approval_request: { actionType: string; targetType: string; targetId: string; automationLevel: string; parameters: Record<string, string> } | null;
}
export interface ConfigEvent {
  event_key: string; event_type: string; occurred_at: string; device_id: string; hostname: string | null; severity: string;
  rule_id: string | null; rule_description: string | null; response_status: string | null; raw_event: Record<string, any> | null;
}

const json = (body: unknown): RequestInit => ({ method: 'POST', body: JSON.stringify(body) });

export const config = {
  catalogue: () => api<{ items: Remediation[]; rollout_approval_threshold: number }>(`${CONFIG}/catalogue`),
  baselines: () => api<{ items: Baseline[] }>(`${CONFIG}/baselines`).then((r) => r.items),
  saveBaseline: (b: { baseline_key: string; name: string; description?: string; items: BaselineItem[] }) =>
    api<Baseline & { changed: boolean }>(`${CONFIG}/baselines`, json(b)),
  deleteBaseline: (key: string) => api(`${CONFIG}/baselines/${encodeURIComponent(key)}`, { method: 'DELETE' }),
  assignments: () => api<{ items: Assignment[] }>(`${CONFIG}/assignments`).then((r) => r.items),
  assign: (device_group: string, baseline_key: string) => api(`${CONFIG}/assignments`, json({ device_group, baseline_key })),
  approve: (group: string) => api(`${CONFIG}/assignments/${encodeURIComponent(group)}/approve`, json({})),
  unassign: (group: string) => api(`${CONFIG}/assignments/${encodeURIComponent(group)}`, { method: 'DELETE' }),
  reconcile: () => api(`${CONFIG}/reconcile`, json({})),
  compliance: () => api<{ items: ComplianceRow[] }>(`${CONFIG}/compliance`).then((r) => r.items),
  device: (id: string) => api<DeviceView>(`${CONFIG}/devices/${encodeURIComponent(id)}`),
  revert: (id: string, reason: string, remediation_ids?: string[]) =>
    api<{ command_id: string }>(`${CONFIG}/devices/${encodeURIComponent(id)}/revert`, json({ reason, remediation_ids })),
  results: (limit = 100) => api<{ items: ConfigEvent[] }>(`${CONFIG}/results?limit=${limit}`).then((r) => r.items),
  drift: (limit = 100) => api<{ items: ConfigEvent[] }>(`${CONFIG}/drift?limit=${limit}`).then((r) => r.items),
  /** Propose a high-impact baseline through the response flow (a second person approves it). */
  propose: (req: NonNullable<DeviceView['approval_request']>) => api<{ actionKey: string }>('/api/v1/response/actions', json(req)),
};

export const MODE_LABEL: Record<ConfigMode, string> = {
  audit: 'Audit (report only)', enforce_once: 'Enforce once', enforce_continuous: 'Enforce continuously',
};
export const PLATFORM_LABEL: Record<string, string> = { windows: 'Windows', linux: 'Linux', darwin: 'macOS' };

export const STATUS_TONE: Record<ItemStatus, string> = {
  compliant: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  drifted: 'bg-amber-50 text-amber-800 border-amber-200',
  failed: 'bg-red-50 text-red-700 border-red-200',
  audit_fail: 'bg-amber-50 text-amber-800 border-amber-200',
  not_applicable: 'bg-slate-50 text-slate-500 border-slate-200',
  unsupported: 'bg-slate-50 text-slate-500 border-slate-200',
  pending: 'bg-sky-50 text-sky-700 border-sky-200',
};

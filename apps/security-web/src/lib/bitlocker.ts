'use client';

import { api } from '@/lib/api';

/** BitLocker escrow and recovery (decision 17, SME MGT-02.1; docs/agent/BITLOCKER-RANSOMWARE.md 2). */
export const BITLOCKER = '/api/v1/agent-control/admin/bitlocker';
export const RANSOMWARE = '/api/v1/agent-control/admin/ransomware';

export interface Volume {
  volume: string; volume_type: string; protection: string; conversion: string; encryption_percentage: number; encryption_method: string;
  protectors: Array<{ id: string; type: string }>; recovery_password: boolean; tpm: { present: boolean; ready: boolean } | null; reported_at: string | null;
}
export interface Compliance { control: string; state: 'pass' | 'fail' | 'unknown' | 'not_applicable'; reason: string; disk_encrypted: boolean; key_escrowed: boolean }
export interface FleetDevice {
  device_id: string; hostname: string; platform: string; device_group: string | null; last_heartbeat_at: string | null;
  module_health: { state: string; detail?: string } | null; volumes: Volume[];
  escrowed: Array<{ id: string; volume: string; protector_id: string; escrowed_at: string; view_count: number; last_viewed_at: string | null }>;
  os_volume: string | null; encryption_method: string | null; protection: string | null; tpm: { present: boolean; ready: boolean } | null;
  reported_at: string | null; compliance: Compliance; pending_escrow: string[];
}
export interface Fleet {
  summary: { devices: number; compliant: number; non_compliant: number; unknown: number; not_applicable: number; encrypted: number; escrowed: number; pending_escrow: number };
  keys: { configured: boolean; provider: string | null; detail: string | null };
  items: FleetDevice[];
}
export interface RecoveryRequest {
  id: string; device_id: string; hostname: string | null; volume: string; protector_id: string; reason: string; ticket: string | null;
  status: 'pending_approval' | 'approved' | 'rejected' | 'revealed' | 'expired'; requested_by: string; requested_at: string;
  approved_by: string | null; decided_at: string | null; decision_note: string | null; revealed_at: string | null; rotate_command_id: string | null;
}
export interface Revealed { request_id: string; device_id: string; volume: string; protector_id: string; recovery_password: string; mask_after_seconds: number; rotation: { requested: boolean; command_id?: string; error?: string } }

const post = (body: unknown): RequestInit => ({ method: 'POST', body: JSON.stringify(body) });
const put = (body: unknown): RequestInit => ({ method: 'PUT', body: JSON.stringify(body) });

export const bitlocker = {
  fleet: () => api<Fleet>(`${BITLOCKER}/fleet`),
  device: (id: string) => api<FleetDevice & { history: any[]; escrow_events: any[] }>(`${BITLOCKER}/devices/${encodeURIComponent(id)}`),
  escrow: (id: string, body: { volume?: string; add_protector?: boolean }) => api<{ command_id: string }>(`${BITLOCKER}/devices/${encodeURIComponent(id)}/escrow`, post(body)),
  autoEscrow: () => api<{ issued: Array<{ device_id: string; command_id: string }> }>(`${BITLOCKER}/auto-escrow/run`, post({})),
  policy: () => api<{ device_group: string | null; policy_version: string | null; section: any; keys: Fleet['keys'] }>(`${BITLOCKER}/policy`),
  publishPolicy: (policy: { enabled: boolean; allow_add_protector?: boolean; report_interval?: string }, device_group: string | null = null) =>
    api<{ version: string }>(`${BITLOCKER}/policy`, put({ device_group, policy })),
  settings: () => api<{ auto_escrow: boolean; rotate_after_view: boolean }>(`${BITLOCKER}/settings`),
  saveSettings: (s: { auto_escrow?: boolean; rotate_after_view?: boolean }) => api(`${BITLOCKER}/settings`, put(s)),
  requests: () => api<{ items: RecoveryRequest[] }>(`${BITLOCKER}/recovery-requests`).then((r) => r.items),
  request: (body: { device_id: string; volume?: string; reason: string; ticket?: string }) => api<RecoveryRequest>(`${BITLOCKER}/recovery-requests`, post(body)),
  approve: (id: string, note: string) => api<RecoveryRequest>(`${BITLOCKER}/recovery-requests/${id}/approve`, post({ note })),
  reject: (id: string, note: string) => api<RecoveryRequest>(`${BITLOCKER}/recovery-requests/${id}/reject`, post({ note })),
  reveal: (id: string) => api<Revealed>(`${BITLOCKER}/recovery-requests/${id}/reveal`, post({})),
  /** Turning BitLocker on is the gated response action ENABLE_BITLOCKER (two people, eight gates). */
  proposeEnable: (deviceId: string, volume: string) => api<{ actionKey: string }>('/api/v1/response/actions', post({
    actionType: 'ENABLE_BITLOCKER', targetType: 'endpoint', targetId: deviceId, automationLevel: 'one_click_approve',
    parameters: { volume: volume.replace(':', '').toLowerCase() } })),
};

export interface GuardDetection {
  event_key: string; occurred_at: string; device_id: string; hostname: string | null; severity: string; rule: string; description: string | null;
  stopped: boolean; action: string | null; mode: string | null; refusal: string | null; process: { name: string | null; path: string | null; pid: number | null };
  suspicious_files: number | null; files_changed_before_stop: number | null; detect_ms: number | null; stop_ms: number | null;
  extensions: string[]; sample: string[]; pattern: string | null; killed: Array<{ pid: number; name: string; outcome: string }>;
  quarantine: { status: string; quarantine_id?: string; reason?: string } | null; isolation: string | null;
}
export interface RansomwareOverview {
  window_days: number;
  detections: { total: number; devices: number; mass_encryption: number; shadow_copy_deletion: number; canary: number; stopped: number; refused: number; detect_only: number };
  prevent_signals: Record<string, number>;
  measurements: { stops: number; stop_ms: { median: number | null; p95: number | null; max: number | null }; files_seen_before_stop: { median: number | null; max: number | null } };
  guard: { devices: number; protect: number; detect: number; not_reporting: number; degraded: number };
  recent: GuardDetection[];
}

export const ransomware = {
  overview: (days = 30) => api<RansomwareOverview>(`${RANSOMWARE}/overview?days=${days}`),
  detections: (days = 30) => api<{ items: GuardDetection[] }>(`${RANSOMWARE}/detections?days=${days}`).then((r) => r.items),
  devices: () => api<{ items: Array<{ device_id: string; hostname: string; platform: string; guard: { state: string; detail: string; mode: string | null };
    last_detection_at: string | null; last_rule: string | null; last_stopped: boolean }> }>(`${RANSOMWARE}/devices`).then((r) => r.items),
  policy: () => api<{ device_group: string | null; policy_version: string | null; section: any }>(`${RANSOMWARE}/policy`),
  publishPolicy: (policy: Record<string, unknown>, device_group: string | null = null) => api<{ version: string }>(`${RANSOMWARE}/policy`, put({ device_group, policy })),
};

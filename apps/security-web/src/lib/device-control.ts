'use client';

import { api } from '@/lib/api';

/** Device control (decision 14 F1, docs/agent/DEVICE-CONTROL.md): admin/device-control routes. */
export const DC = '/api/v1/agent-control/admin/device-control';
const RESP = '/api/v1/response/actions';

export const DC_ACTIONS = ['allow', 'audit', 'read_only', 'block'] as const;
export type DcAction = (typeof DC_ACTIONS)[number];
/** Classes an operator may set; hid and hub are never blocked and are not offered. */
export const DC_CLASSES: Array<{ id: string; label: string; readOnly: boolean; followsDefault: boolean }> = [
  { id: 'mass_storage', label: 'USB storage', readOnly: true, followsDefault: true },
  { id: 'mtp', label: 'Phones and cameras (MTP/PTP)', readOnly: false, followsDefault: true },
  { id: 'cd_dvd', label: 'CD / DVD', readOnly: true, followsDefault: true },
  { id: 'bluetooth', label: 'Bluetooth file transfer', readOnly: false, followsDefault: true },
  { id: 'other', label: 'Other USB devices', readOnly: false, followsDefault: true },
  { id: 'printer', label: 'Printers', readOnly: false, followsDefault: false },
  { id: 'audio', label: 'Audio', readOnly: false, followsDefault: false },
  { id: 'video', label: 'Cameras (video)', readOnly: false, followsDefault: false },
  { id: 'smart_card', label: 'Smart card readers', readOnly: false, followsDefault: false },
  { id: 'network', label: 'USB network adapters', readOnly: false, followsDefault: false },
];

export interface DcPolicy {
  enabled?: boolean; mode?: 'enforce' | 'audit'; default_action?: 'allow' | 'audit' | 'block';
  classes?: Record<string, DcAction>; allow_list?: Array<{ id: string; note?: string }>;
  encrypted_models?: Array<{ id: string; name?: string }>; notify_text?: string; max_exception_hours?: number;
  poll_interval_seconds?: number; linux_strict?: boolean;
}
export interface DcPolicyView {
  base: DcPolicy | null; overrides: Array<{ device_group: string; policy: DcPolicy }>;
  updated: Array<{ device_group: string | null; updated_by: string; updated_at: string }>;
  effective: Array<{ device_group: string | null; section: DcPolicy; sha256: string }>;
}
export interface DcDevice {
  device_id: string; hostname: string | null; vendor_id: string; product_id: string; serial: string; id: string | null;
  device_class: string; bus: string; name: string | null; first_seen: string; last_seen: string; blocks: number;
  last_event: string; last_status: string | null; last_user: string | null;
}
export interface DcBlock {
  event_key: string; occurred_at: string; device_id: string; hostname: string | null; user_name: string | null;
  severity: string; response_status: string; raw_event: Record<string, any> | null; device: Record<string, string> | null;
}
export interface DcException {
  action_key: string; device_id: string; device: string | null; expires_at: string | null; requested_by: string;
  approved_by: string[]; requested_at: string; action_status: string; command_id: string | null; command_status: string | null; state: string;
}

const json = (method: string, body: unknown): RequestInit => ({ method, body: JSON.stringify(body) });

export const deviceControl = {
  policy: () => api<DcPolicyView>(`${DC}/policy`),
  savePolicy: (device_group: string, policy: DcPolicy) => api(`${DC}/policy`, json('PUT', { device_group: device_group || null, policy })),
  deleteOverride: (group: string) => api(`${DC}/policy/${encodeURIComponent(group)}`, { method: 'DELETE' }),
  publish: (device_group: string | null, all = false) =>
    api<{ published: Array<{ device_group: string | null; version: string; sha256: string }>; commands: Array<{ device_id: string; type: string; command_id?: string; refused?: string }> }>(
      `${DC}/publish`, json('POST', all ? { all: true } : { device_group })),
  devices: (limit = 200) => api<{ items: DcDevice[] }>(`${DC}/devices?limit=${limit}`).then((r) => r.items),
  blocks: (limit = 100) => api<{ items: DcBlock[] }>(`${DC}/blocks?limit=${limit}`).then((r) => r.items),
  exceptions: () => api<{ items: DcException[] }>(`${DC}/exceptions`).then((r) => r.items),
  breakGlass: (deviceId: string, reason: string) => api(`${DC}/endpoints/${encodeURIComponent(deviceId)}/break-glass`, json('POST', { reason })),
  reapply: (deviceId: string) => api(`${DC}/endpoints/${encodeURIComponent(deviceId)}/reapply`, json('POST', {})),
  revoke: (deviceId: string, device: string, reason: string) =>
    api(`${DC}/endpoints/${encodeURIComponent(deviceId)}/revoke-exception`, json('POST', { device, reason })),
  /** A temporary exception is a response action: one person proposes, another approves. */
  requestException: (endpoint: string, device: string, hours: number) =>
    api<{ actionKey: string }>(RESP, json('POST', {
      actionType: 'ALLOW_DEVICE_TEMPORARILY', targetType: 'endpoint', targetId: endpoint, automationLevel: 'one_click_approve',
      parameters: { device, expiresAt: String(Math.floor(Date.now() / 1000) + Math.round(hours * 3600)) },
    })),
  approve: (actionKey: string) => api(`${RESP}/${encodeURIComponent(actionKey)}/approve`, json('POST', {})),
  execute: (actionKey: string) => api<{ dispatch?: { dispatched: boolean; detail: string } }>(`${RESP}/${encodeURIComponent(actionKey)}/execute`, json('POST', {})),
};

export const USB_DEVICE_RE = /^[0-9a-f]{4}:[0-9a-f]{4}(:[A-Za-z0-9._-]{1,64})?$/;

/** "0781:5581:SERIAL note text" per line → list entries. */
export function parseIdLines(text: string, textKey: 'note' | 'name'): Array<Record<string, string>> {
  return text.split('\n').map((l) => l.trim()).filter(Boolean).map((l) => {
    const [id, ...rest] = l.split(/\s+/);
    const t = rest.join(' ').trim();
    return t ? { id, [textKey]: t } : { id };
  });
}

export function idLines(list: Array<{ id: string; note?: string; name?: string }> | undefined): string {
  return (list ?? []).map((e) => [e.id, e.note ?? e.name ?? ''].join(' ').trim()).join('\n');
}

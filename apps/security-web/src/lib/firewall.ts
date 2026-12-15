'use client';

import { api } from '@/lib/api';

/** Host firewall management (decision 14, batch F2): admin/firewall routes. */
export const FIREWALL = '/api/v1/agent-control/admin/firewall';

export interface FirewallSummary { enabled: boolean; mode: 'enforce' | 'audit'; default_inbound: 'allow' | 'block'; groups: number; rules: number }
export interface FirewallPolicy {
  policy_key: string; name: string; description: string; document: Record<string, any>; section_sha256: string; version: number;
  updated_by: string; updated_at: string; summary: FirewallSummary | null;
}
export interface FirewallRollout {
  id: string; action: 'apply' | 'remove'; policy_key: string | null; policy_version: number | null; device_group: string | null;
  section_sha256: string | null; target_devices: number; status: 'pending_approval' | 'rejected' | 'dispatched'; reason: string;
  requested_by: string; requested_at: string; approved_by: string | null; decided_by: string | null; decided_at: string | null;
  decision_note: string | null; agent_policy_version: string | null; dispatched_at: string | null;
  dispatch_summary: { issued: Array<{ device_id: string; command_id: string }>; refused: Array<{ device_id: string; reason: string }>; redispatch: boolean } | null;
  needs_approval?: boolean;
}
export interface FirewallDevice {
  device_id: string; hostname: string; platform: string; device_group: string | null; last_heartbeat_at: string | null;
  health: { state: string; detail?: string } | null; last_state: string | null; status_at: string | null; applied_sha256: string | null;
  mode: string | null; method: string | null; default_inbound: string | null; rules_applied: number | null;
  rules_skipped: Array<{ id: string; reason: string }>; drift: string | null; reason: string | null;
  last_rollback: { at: string; reason: string | null; reverted_sha256: string | null } | null;
  expected: { rollout_id: string; action: string; policy_key: string | null; sha256: string | null } | null;
  state: 'in_sync' | 'pending' | 'drift' | 'rolled_back' | 'failed' | 'refused' | 'removed' | 'not_applied';
}
export interface FirewallBlock {
  event_key: string; occurred_at: string; device_id: string; hostname: string | null; response_status: string | null; rule_id: string | null;
  source_ip: string | null; source_port: number | null; destination_ip: string | null; destination_port: number | null;
  protocol: string | null; direction: string | null; raw_event: Record<string, any> | null;
}

const json = (body: unknown): RequestInit => ({ method: 'POST', body: JSON.stringify(body) });

export const firewall = {
  policies: () => api<{ items: FirewallPolicy[] }>(`${FIREWALL}/policies`).then((r) => r.items),
  savePolicy: (p: { policy_key: string; name?: string; description?: string; document: unknown }) => api<FirewallPolicy>(`${FIREWALL}/policies`, json(p)),
  rollouts: () => api<{ items: FirewallRollout[] }>(`${FIREWALL}/rollouts`).then((r) => r.items),
  requestRollout: (r: { action: 'apply' | 'remove'; policy_key?: string; device_group?: string | null; reason?: string }) =>
    api<FirewallRollout>(`${FIREWALL}/rollouts`, json(r)),
  approve: (id: string, note: string) => api<FirewallRollout>(`${FIREWALL}/rollouts/${id}/approve`, json({ note })),
  reject: (id: string, note: string) => api<FirewallRollout>(`${FIREWALL}/rollouts/${id}/reject`, json({ note })),
  redispatch: (id: string) => api<FirewallRollout>(`${FIREWALL}/rollouts/${id}/dispatch`, json({})),
  devices: () => api<{ items: FirewallDevice[] }>(`${FIREWALL}/devices`).then((r) => r.items),
  blocks: (limit = 200) => api<{ items: FirewallBlock[] }>(`${FIREWALL}/blocks?limit=${limit}`).then((r) => r.items),
};

/** An example policy for a new document (docs/agent/HOST-FIREWALL.md section 2). */
export const EXAMPLE_POLICY = {
  enabled: true,
  mode: 'audit',
  default_inbound: 'block',
  rollback_window: '5m',
  groups: [
    { id: 'smb-admin-only', name: 'Block inbound SMB from non-admin subnets', rules: [
      { id: 'smb-admins', direction: 'inbound', action: 'allow', protocol: 'tcp', local_ports: ['445'], remote_addresses: ['10.20.0.0/24'] },
      { id: 'smb-others', direction: 'inbound', action: 'block', protocol: 'tcp', local_ports: ['445'] },
    ] },
    { id: 'rdp-jump-only', name: 'Block RDP except jump hosts', rules: [
      { id: 'rdp-jump', direction: 'inbound', action: 'allow', protocol: 'tcp', local_ports: ['3389'], remote_addresses: ['10.30.1.10'] },
      { id: 'rdp-others', direction: 'inbound', action: 'block', protocol: 'tcp', local_ports: ['3389'] },
    ] },
  ],
  rules: [],
};

/** Rules of a document in evaluation order, with their group. */
export function flattenRules(doc: Record<string, any> | null | undefined): Array<Record<string, any> & { group: string }> {
  if (!doc) return [];
  const out: Array<Record<string, any> & { group: string }> = [];
  for (const g of Array.isArray(doc.groups) ? doc.groups : []) {
    for (const r of Array.isArray(g?.rules) ? g.rules : []) out.push({ ...r, group: g.name || g.id, groupEnabled: g.enabled !== false });
  }
  for (const r of Array.isArray(doc.rules) ? doc.rules : []) out.push({ ...r, group: '—', groupEnabled: true });
  return out;
}

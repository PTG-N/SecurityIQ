'use client';

import { api } from '@/lib/api';

/** Private access and web filtering (decision 14): admin/access routes. */
export const ACCESS = '/api/v1/agent-control/admin/access';

export interface AccessApp {
  app_key: string; name: string; hosts: string[]; ports: string[]; gateways: string[]; enabled: boolean; updated_at?: string;
  /** gateway (direct) or broker (zero-trust access without VPN, ZTA-BROKER.md). */
  route?: 'gateway' | 'broker';
}
export interface AccessRule {
  rule_key: string; app_key: string; priority: number; action: 'allow' | 'deny'; device_groups: string[]; users: string[];
  require: { max_state_age_seconds?: number; healthy_agent?: boolean; posture_pass?: boolean }; enabled: boolean;
}
export interface AccessGateway {
  gateway_key: string; name: string; address: string; server_name: string; names: string[]; enabled: boolean;
  device_id: string | null; certificate_sha256: string | null; registered_at: string | null; last_seen_at: string | null;
  policy_version: string | null; last_stats: Record<string, number> | null; agent_version: string | null;
  registration_expires_at: string | null; state: string;
}
export interface CreatedGateway extends AccessGateway { registration_code: string; enrolment_token: string; enrolment_token_expires_at: string }
export interface AccessEvent {
  event_key: string; occurred_at: string; device_id: string; hostname: string | null; severity: string; response_status: string | null;
  destination_ip: string | null; destination_port: number | null; domain: string | null; module: string | null;
  raw_event: Record<string, any> | null;
}

const json = (body: unknown): RequestInit => ({ method: 'POST', body: JSON.stringify(body) });

export const access = {
  apps: () => api<{ items: AccessApp[] }>(`${ACCESS}/apps`).then((r) => r.items),
  saveApp: (a: Partial<AccessApp>) => api<AccessApp>(`${ACCESS}/apps`, json(a)),
  deleteApp: (key: string) => api(`${ACCESS}/apps/${encodeURIComponent(key)}`, { method: 'DELETE' }),
  rules: () => api<{ items: AccessRule[] }>(`${ACCESS}/rules`).then((r) => r.items),
  saveRule: (r: Partial<AccessRule>) => api<AccessRule>(`${ACCESS}/rules`, json(r)),
  deleteRule: (key: string) => api(`${ACCESS}/rules/${encodeURIComponent(key)}`, { method: 'DELETE' }),
  gateways: () => api<{ items: AccessGateway[] }>(`${ACCESS}/gateways`).then((r) => r.items),
  createGateway: (g: { gateway_key: string; name?: string; address: string; server_name?: string }) =>
    api<CreatedGateway>(`${ACCESS}/gateways`, json(g)),
  setGatewayEnabled: (key: string, enabled: boolean) => api(`${ACCESS}/gateways/${encodeURIComponent(key)}/enabled`, json({ enabled })),
  agentSection: () => api<Record<string, unknown>>(`${ACCESS}/agent-section`),
  publish: (device_group: string) => api<{ version: string; device_group: string | null; sections: string[] }>(`${ACCESS}/publish`,
    json({ device_group: device_group || null })),
  connections: (limit = 100) => api<{ items: AccessEvent[] }>(`${ACCESS}/connections?limit=${limit}`).then((r) => r.items),
  webBlocks: (limit = 100) => api<{ items: AccessEvent[] }>(`${ACCESS}/web-blocks?limit=${limit}`).then((r) => r.items),
};

/** Split a comma- or newline-separated field into trimmed entries. */
export function splitList(s: string): string[] {
  return s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
}

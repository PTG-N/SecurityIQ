'use client';

import { api, getToken } from '@/lib/api';

/** Perimeter and data protection (decision 15): integrations/* routes. */
export const INT = '/api/v1/integrations';
export const DATA_SECURITY = '/api/v1/data-security';

export interface HostRule {
  rule_key: string; surface: 'web' | 'dns'; kind: 'domain' | 'url' | 'category'; value: string; action: 'allow' | 'block';
  enabled: boolean; note: string; updated_by: string; updated_at: string;
}
export interface FwRule {
  rule_key: string; name: string; position: number; direction: 'inbound' | 'outbound'; action: 'allow' | 'block'; protocol: string;
  local_ports: string[]; remote_ports: string[]; remote_addresses: string[]; enabled: boolean;
}
export interface Detector {
  detector_key: string; name: string; kind: 'builtin' | 'keywords' | 'regex'; builtin: string | null; keywords: string[] | null;
  pattern: string | null; case_sensitive: boolean; min_matches: number; severity: string; enabled: boolean;
}
export interface AgentEvent {
  event_key: string; occurred_at: string; device_id: string; hostname: string | null; event_type: string; severity: string;
  response_status: string | null; rule_id: string | null; rule_description: string | null; source_ip: string | null;
  destination_ip: string | null; destination_port: number | null; file_path: string | null; domain: string | null;
  protocol: string | null; direction: string | null; module: string | null; raw_event: Record<string, any> | null;
}
export interface DlpSettings {
  enabled: boolean; watched_folders: string[]; extensions: string[]; max_file_bytes: number; max_files_per_minute: number;
  removable_enabled: boolean; removable_action: 'audit' | 'block';
}

const post = (body: unknown): RequestInit => ({ method: 'POST', body: JSON.stringify(body) });
const patch = (body: unknown): RequestInit => ({ method: 'PATCH', body: JSON.stringify(body) });
const del: RequestInit = { method: 'DELETE' };
const enc = encodeURIComponent;

export const perimeter = {
  summary: () => api<any>(`${INT}/perimeter/summary`),
  policies: () => api<any>(`${INT}/policies`),
  rules: (surface: 'web-gateway' | 'dns-security') => api<{ items: HostRule[] }>(`${INT}/${surface}/rules`).then((r) => r.items),
  saveRule: (surface: 'web-gateway' | 'dns-security', r: Record<string, unknown>) => api(`${INT}/${surface}/rules`, post(r)),
  toggleRule: (surface: 'web-gateway' | 'dns-security', key: string, enabled: boolean) => api(`${INT}/${surface}/rules/${enc(key)}`, patch({ enabled })),
  deleteRule: (surface: 'web-gateway' | 'dns-security', key: string) => api(`${INT}/${surface}/rules/${enc(key)}`, del),
  publish: (device_group: string, upstreams?: string[]) =>
    api<{ version: string }>(`${INT}/dns-security/publish`, post({ device_group: device_group || null, ...(upstreams?.length ? { upstreams } : {}) })),
  acl: (body: Record<string, unknown>) => api<any>(`${INT}/web-gateway/acl-check`, post(body)),
  events: (path: string) => api<{ items: AgentEvent[] }>(`${INT}/${path}?limit=200`).then((r) => r.items),
  status: (path: string) => api<any>(`${INT}/${path}/status`),
  fwRules: () => api<{ items: FwRule[] }>(`${INT}/network-security/rules`).then((r) => r.items),
  saveFwRule: (r: Record<string, unknown>) => api(`${INT}/network-security/rules`, post(r)),
  toggleFwRule: (key: string, enabled: boolean) => api(`${INT}/network-security/rules/${enc(key)}`, patch({ enabled })),
  deleteFwRule: (key: string) => api(`${INT}/network-security/rules/${enc(key)}`, del),
  preview: (mode: string, defaultInbound: string) =>
    api<any>(`${INT}/network-security/ruleset-preview?mode=${enc(mode)}&default_inbound=${enc(defaultInbound)}`),
  apply: (body: Record<string, unknown>) => api<any>(`${INT}/network-security/apply`, post(body)),
  detection: (group: string) => api<any>(`${INT}/network-security/detection?device_group=${enc(group)}`),
  publishDetection: (device_group: string, section: Record<string, unknown>) =>
    api<any>(`${INT}/network-security/detection`, post({ device_group: device_group || null, section })),
  /** The RPZ zone is text, not JSON: fetched with the token and saved as a file. */
  async downloadZone(): Promise<void> {
    const base = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';
    const token = getToken();
    const res = await fetch(`${base}${INT}/dns-security/rpz-zone`, { headers: token ? { Authorization: `Bearer ${token}` } : {}, credentials: 'include' });
    if (!res.ok) throw new Error(`Could not download the zone (${res.status})`);
    const url = URL.createObjectURL(await res.blob());
    const a = document.createElement('a');
    a.href = url;
    a.download = 'securityiq.rpz.zone';
    a.click();
    URL.revokeObjectURL(url);
  },
};

export const dlp = {
  detectors: () => api<{ items: Detector[]; builtins: Array<{ builtin: string; label: string }> }>(`${INT}/dlp/rules`),
  saveDetector: (d: Record<string, unknown>) => api(`${INT}/dlp/rules`, post(d)),
  toggleDetector: (key: string, enabled: boolean) => api(`${INT}/dlp/rules/${enc(key)}`, patch({ enabled })),
  deleteDetector: (key: string) => api(`${INT}/dlp/rules/${enc(key)}`, del),
  test: (text: string) => api<any>(`${INT}/dlp/test`, post({ text })),
  settings: () => api<DlpSettings>(`${INT}/dlp/settings`),
  saveSettings: (s: Record<string, unknown>) => api<DlpSettings>(`${INT}/dlp/settings`, post(s)),
  publish: (device_group: string) => api<{ version: string; sha256: string }>(`${INT}/dlp/publish`, post({ device_group: device_group || null })),
  rollouts: () => api<{ items: any[] }>(`${INT}/dlp/enforcement`).then((r) => r.items),
  requestRollout: (body: Record<string, unknown>) => api<any>(`${INT}/dlp/enforcement`, post(body)),
  approve: (id: string) => api(`${INT}/dlp/enforcement/${enc(id)}/approve`, post({})),
  reject: (id: string) => api(`${INT}/dlp/enforcement/${enc(id)}/reject`, post({})),
  events: () => api<{ items: AgentEvent[] }>(`${INT}/dlp/events?limit=200`).then((r) => r.items),
  status: () => api<any>(`${INT}/dlp/status`),
  assets: () => api<any>(`${DATA_SECURITY}/assets`),
  movement: () => api<any[]>(`${DATA_SECURITY}/movement`),
  dsSummary: () => api<any>(`${DATA_SECURITY}/summary`),
};

/** Split a comma- or newline-separated field into trimmed entries. */
export function splitList(s: string): string[] {
  return s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
}

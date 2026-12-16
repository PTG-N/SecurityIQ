'use client';

import { api } from '@/lib/api';

/** Digital experience monitoring (decision 14, batch D1): admin/experience routes. */
export const EXPERIENCE = '/api/v1/agent-control/admin/experience';

export type ScoreBand = 'good' | 'fair' | 'poor' | 'no_data';
export interface ScoreComponent { name: string; weight: number; score: number; inputs: Record<string, number | null>; detail: string }
export interface DeviceScore {
  device_id: string; hostname: string; platform: string; device_group: string | null; site: string;
  os_build: string | null; gateway_subnet: string | null; network_kind: string | null; last_sample_at: string | null;
  samples_last_hour: number; score: number | null; band: ScoreBand; components: ScoreComponent[]; missing: string[];
}
export interface GroupRow { key: string; devices: number; avg_score: number | null; poor: number }
export interface Overview {
  fleet: { devices: number; scored: number; avg_score: number | null; bands: Record<ScoreBand, number> };
  worst: DeviceScore[]; by_site: GroupRow[]; by_network: GroupRow[]; by_os_build: GroupRow[];
  targets: Array<{ target_id: string; n: number; ok: number; slow: number; success_pct: number | null }>;
  apps: Array<{ app: string; crashes: number; hangs: number }>;
  open_alerts: number;
}
export interface ProbeHour { target_id: string; hour: string; n: number; ok: number; slow: number; ttfb_avg_ms: number | null; ttfb_max_ms: number | null }
export interface AppHour { app: string; hour: string; crashes: number; hangs: number; devices: number }
export interface TrendHour { hour: string; devices: number; cpu_avg: number | null; mem_avg: number | null; gateway_rtt_ms: number | null; dns_ms: number | null; crashes: number; hangs: number }
export interface ExperienceAlert {
  id: string; kind: 'probe_degraded' | 'probe_slow' | 'score_degraded'; group_key: string; subject: string; state: 'open' | 'resolved';
  opened_at: string; last_evaluated_at: string; resolved_at: string | null; resolution: string | null; detail: Record<string, any>;
}
export interface DeviceDetail extends DeviceScore {
  samples: Array<Record<string, any>>;
  probes: Array<{ target_id: string; host: string; via: string; ok: boolean; status: number; dns_ms: number | null; connect_ms: number | null;
    tls_ms: number | null; ttfb_ms: number | null; total_ms: number | null; slow: boolean; error: string | null; observed_at: string }>;
}
export interface PolicyView {
  device_group: string | null; policy_version: string | null; section: Record<string, any> | null;
  summary: { enabled: boolean; targets: Array<{ id: string; name: string; host: string; via_access: boolean; slow_ms: number }> };
}

const enc = encodeURIComponent;

export const experience = {
  overview: () => api<Overview>(`${EXPERIENCE}/overview`),
  devices: (group = '') => api<{ items: DeviceScore[] }>(`${EXPERIENCE}/devices${group ? `?group=${enc(group)}` : ''}`).then((r) => r.items),
  device: (id: string) => api<DeviceDetail>(`${EXPERIENCE}/devices/${enc(id)}?hours=24`),
  probes: (hours = 24) => api<{ items: ProbeHour[] }>(`${EXPERIENCE}/probes?hours=${hours}`).then((r) => r.items),
  apps: (hours = 24) => api<{ items: AppHour[] }>(`${EXPERIENCE}/apps?hours=${hours}`).then((r) => r.items),
  trend: (hours = 24) => api<{ items: TrendHour[] }>(`${EXPERIENCE}/trend?hours=${hours}`).then((r) => r.items),
  alerts: (state = '') => api<{ items: ExperienceAlert[] }>(`${EXPERIENCE}/alerts${state ? `?state=${state}` : ''}`).then((r) => r.items),
  policy: (group: string) => api<PolicyView>(`${EXPERIENCE}/policy${group ? `?device_group=${enc(group)}` : ''}`),
  publish: (device_group: string | null, policy: unknown) =>
    api<{ version: string; device_group: string | null }>(`${EXPERIENCE}/policy`, { method: 'PUT', body: JSON.stringify({ device_group, policy }) }),
};

/** A starting section for the editor (docs/agent/EXPERIENCE.md section 3). */
export const EXAMPLE_POLICY = {
  enabled: true,
  sample_interval: '60s',
  report_interval: '5m',
  probe_interval: '5m',
  targets: [
    { id: 'intranet', name: 'Intranet home', url: 'https://intranet.example.internal/', slow_ms: 800 },
    { id: 'm365', name: 'Microsoft 365 sign-in', url: 'https://login.microsoftonline.com/', method: 'HEAD' },
  ],
};

/** Categorical series colours in fixed order (never cycled; a 9th target folds into the table only). */
export const SERIES = ['#257de0', '#f47230', '#00b894', '#f2a600', '#ee7fac', '#008a17', '#6a4ce2', '#ec4647'];

/** Pivot hourly rows into one row per hour with a key per series (for line charts). */
export function pivot<T extends { hour: string }>(rows: T[], series: (r: T) => string, value: (r: T) => number | null): Array<Record<string, any>> {
  const byHour = new Map<string, Record<string, any>>();
  for (const r of rows) {
    const h = byHour.get(r.hour) ?? { hour: r.hour };
    h[series(r)] = value(r);
    byHour.set(r.hour, h);
  }
  return Array.from(byHour.values()).sort((a, b) => String(a.hour).localeCompare(String(b.hour)));
}

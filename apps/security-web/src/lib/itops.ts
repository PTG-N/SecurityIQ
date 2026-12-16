'use client';

/**
 * IT Operations (decision 15, scope lane itops): the routes the console
 * calls, and small formatting helpers. Every route reads SecurityIQ agent
 * data (docs/agent/scope/itops.md).
 */
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '@/lib/api';

export const V1 = '/api/v1';
export const IT = {
  hygiene: `${V1}/it-hygiene`,
  posture: `${V1}/endpoint-posture`,
  windows: `${V1}/response/maintenance-windows`,
  software: `${V1}/software-deployment`,
  mgmt: `${V1}/endpoint-management`,
  sensor: `${V1}/sensor-rollout`,
  jobs: `${V1}/agent-jobs`,
  endpoints: `${V1}/endpoints`,
  usb: (deviceId: string) => `${V1}/endpoint-security/endpoints/${encodeURIComponent(deviceId)}/usb-history`,
  reportingCoverage: `${V1}/reporting/coverage`,
  // Incumbent tools mapped to SecurityIQ agent modules (decision 15); not a connector route.
  incumbentCoverage: '/api/v1/integrations/coverage',
  // Rebuilt on the agent's own records (decision 15).
  inventorySync: '/api/v1/endpoint-management/sync',
} as const;

export const ITOPS_CAP = {
  read: 'endpoint:read',
  write: 'endpoint:write',
  manage: 'endpoint:agent_manage',
  propose: 'response:recommend',
  approve: 'response:approve',
  liveQuery: 'endpoint:live_query',
  report: 'report:read',
} as const;

export function useGet<T = any>(key: unknown[], path: string | null, enabled = true) {
  return useQuery<T>({ queryKey: ['itops', ...key], queryFn: () => api<T>(path!), enabled: enabled && !!path, retry: false });
}

/** A POST/PUT that refreshes every IT Operations query when it succeeds. */
export function useAction<T = any>(method: 'POST' | 'PUT' = 'POST') {
  const qc = useQueryClient();
  return useMutation<T, unknown, { path: string; body?: unknown }>({
    mutationFn: ({ path, body }) => api<T>(path, { method, body: JSON.stringify(body ?? {}) }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['itops'] }),
  });
}

export function fmtTime(t: string | null | undefined): string {
  if (!t) return '—';
  const d = new Date(t);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
}

export function fmtMb(mb: number | null | undefined): string {
  if (mb === null || mb === undefined) return '—';
  return mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${mb} MB`;
}

export const LIFECYCLE_CLASS: Record<string, string> = {
  eol: 'bg-red-50 text-red-800', eol_soon: 'bg-amber-50 text-amber-800', supported: 'bg-emerald-50 text-emerald-800', unknown: 'bg-slate-100 text-slate-600',
};
export const LIFECYCLE_LABEL: Record<string, string> = { eol: 'End of life', eol_soon: 'EOL soon', supported: 'Supported', unknown: 'Unknown' };
export const VERDICT_CLASS: Record<string, string> = {
  unauthorized: 'bg-red-50 text-red-800', approved: 'bg-emerald-50 text-emerald-800', unlisted: 'bg-slate-100 text-slate-600',
};
export const SEVERITY_CLASS: Record<string, string> = {
  critical: 'bg-red-100 text-red-800', high: 'bg-orange-50 text-orange-800', medium: 'bg-amber-50 text-amber-800', low: 'bg-slate-100 text-slate-700', info: 'bg-slate-50 text-slate-500',
};

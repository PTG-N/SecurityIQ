'use client';

import { api } from '@/lib/api';

/**
 * SOC console helpers (decision 15, docs/agent/scope/soc.md). Every route
 * reads SecurityIQ agent data on the server.
 */
export const V1 = '/api/v1';
export const TI = `${V1}/integrations/threat-intel`;
export const IOC = `${V1}/endpoint-security/threat-intel`;

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export const TLPS = ['clear', 'green', 'amber', 'amber+strict', 'red'] as const;
export const INDICATOR_TYPES = ['sha256', 'sha1', 'md5', 'domain', 'ipv4', 'ipv6', 'url', 'cidr'] as const;
export const INCIDENT_STATUSES = ['new', 'investigating', 'contained', 'resolved', 'closed'] as const;

export const SEV_CLASS: Record<string, string> = {
  critical: 'bg-red-100 text-red-800', high: 'bg-orange-100 text-orange-800', medium: 'bg-amber-50 text-amber-800',
  low: 'bg-sky-50 text-sky-800', info: 'bg-slate-100 text-slate-700',
};
export const SLA_CLASS: Record<string, string> = {
  within: 'bg-emerald-50 text-emerald-800', at_risk: 'bg-amber-50 text-amber-800', breached: 'bg-red-100 text-red-800',
  met: 'bg-emerald-50 text-emerald-800', missed: 'bg-red-50 text-red-700',
};
export const TLP_CLASS: Record<string, string> = {
  clear: 'bg-white text-slate-700 border border-slate-300', green: 'bg-emerald-600 text-white', amber: 'bg-amber-500 text-black',
  'amber+strict': 'bg-amber-600 text-black', red: 'bg-red-600 text-white',
};

export const get = <T = any>(path: string) => api<T>(path);
export const post = <T = any>(path: string, body: unknown) => api<T>(path, { method: 'POST', body: JSON.stringify(body) });
export const put = <T = any>(path: string, body: unknown) => api<T>(path, { method: 'PUT', body: JSON.stringify(body) });

export const qs = (o: Record<string, string | number | boolean | undefined | null>) => {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(o)) if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
  const s = p.toString();
  return s ? `?${s}` : '';
};

export function minutes(m: number | null | undefined): string {
  if (m === null || m === undefined) return '—';
  if (m < 60) return `${Math.round(m)} min`;
  if (m < 60 * 48) return `${(m / 60).toFixed(1)} h`;
  return `${(m / 1440).toFixed(1)} d`;
}

/** Read a File as base64 (no data: prefix). */
export function fileBase64(f: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result).replace(/^data:[^,]*,/, ''));
    r.onerror = () => reject(r.error);
    r.readAsDataURL(f);
  });
}

/**
 * Threat Intelligence area (lane ti, docs/agent/THREAT-INTEL.md): routes and
 * small helpers. Every page reads SecurityIQ's own store and agents.
 */
export const TIP = '/api/v1/integrations/threat-intel';
export const TI_INDICATOR_TYPES = ['sha256', 'sha1', 'md5', 'domain', 'ipv4', 'ipv6', 'cidr', 'url'] as const;
export const ALLOW_TYPES = ['sha256', 'sha1', 'md5', 'domain', 'ipv4', 'ipv6', 'cidr'] as const;
export const LAYER_MODES = ['off', 'audit', 'block'] as const;
export const HEALTH_CLASS: Record<string, string> = {
  fresh: 'bg-emerald-50 text-emerald-800', stale: 'bg-amber-50 text-amber-800', failing: 'bg-red-100 text-red-800',
  missing: 'bg-slate-100 text-slate-600', disabled: 'bg-slate-100 text-slate-500',
};
export const MODE_CLASS: Record<string, string> = {
  block: 'bg-red-50 text-red-800', audit: 'bg-amber-50 text-amber-800', off: 'bg-slate-100 text-slate-500',
};
export const LAYER_LABEL: Record<string, string> = { hash: 'File hashes (prevent)', domain: 'Domains (web filter)', ip: 'IP addresses (host firewall)' };

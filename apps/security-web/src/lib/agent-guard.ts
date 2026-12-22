/**
 * Lane agentctl: console client for api/v1/agent-guard
 * (docs/agent/AGENT-CONTROL-GUARDRAILS.md). The server is the authority for
 * every rule and limit; these are thin calls. The local-pilot e2e
 * (deploy/local-pilot/ci/agentctl-e2e.mjs) exercises the same routes.
 */
import { api } from './api';

export const GUARD = '/api/v1/agent-guard';

export const FEATURES = ['process_block', 'quarantine', 'isolation', 'firewall', 'device_control', 'dlp_block',
  'config_enforce', 'web_filter', 'software_changes'] as const;

export const FEATURE_LABELS: Record<string, string> = {
  process_block: 'Process and hash blocking', quarantine: 'Quarantine (manual and automatic)', isolation: 'Network isolation (new)',
  firewall: 'Host firewall rules', device_control: 'USB / device control blocking', dlp_block: 'DLP blocking',
  config_enforce: 'Configuration enforcement', web_filter: 'DNS web filter', software_changes: 'Software and patch installs',
};

export const REQUEST_KIND_LABELS: Record<string, string> = {
  uninstall_token: 'Uninstall / stop token', offline_code: 'Offline break-glass code', kill_switch: 'Kill switch',
  protected_override: 'Protected-asset override', protected_removal: 'Protected-asset removal', blast_radius: 'Blast-radius approval',
  group_safe_mode: 'Group safe mode',
};

const json = (method: string, body: unknown) => ({ method, body: JSON.stringify(body) });
const qs = (q: Record<string, string | number | undefined>) => {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) if (v !== undefined && v !== '') p.set(k, String(v));
  const s = p.toString();
  return s ? `?${s}` : '';
};

export const guard = {
  settings: () => api(`${GUARD}/settings`),
  saveSettings: (b: unknown) => api(`${GUARD}/settings`, json('PUT', b)),
  decisions: (q: { outcome?: string; rule?: string; device_id?: string; limit?: number } = {}) => api(`${GUARD}/decisions${qs(q)}`),
  protectedAssets: () => api(`${GUARD}/protected-assets`),
  addProtected: (b: { kind: string; value: string; reason: string }) => api(`${GUARD}/protected-assets`, json('POST', b)),
  requests: (q: { kind?: string; state?: string } = {}) => api(`${GUARD}/requests${qs(q)}`),
  createRequest: (b: Record<string, unknown>) => api(`${GUARD}/requests`, json('POST', b)),
  approve: (id: string) => api(`${GUARD}/requests/${encodeURIComponent(id)}/approve`, json('POST', {})),
  reject: (id: string, note = '') => api(`${GUARD}/requests/${encodeURIComponent(id)}/reject`, json('POST', { note })),
  secret: (id: string) => api(`${GUARD}/requests/${encodeURIComponent(id)}/secret`),
  killSwitches: () => api(`${GUARD}/kill-switches`),
  safeMode: () => api(`${GUARD}/safe-mode`),
  setSafeMode: (deviceId: string, state: 'on' | 'off', reason: string) =>
    api(`${GUARD}/devices/${encodeURIComponent(deviceId)}/safe-mode`, json('POST', { state, reason })),
  deviceGuard: (deviceId: string) => api(`${GUARD}/devices/${encodeURIComponent(deviceId)}/guard`),
  modules: (group = '') => api(`${GUARD}/modules${qs({ device_group: group })}`),
  setModules: (b: { device_group: string; modules: Record<string, boolean | null> }) => api(`${GUARD}/modules`, json('PUT', b)),
  breakers: () => api(`${GUARD}/breakers`),
  resetBreaker: (device_id: string, module: string) => api(`${GUARD}/breakers/reset`, json('POST', { device_id, module })),
  tamper: (days = 7) => api(`${GUARD}/tamper${qs({ days })}`),
  rollouts: () => api(`${GUARD}/rollouts`),
  createRollout: (b: Record<string, unknown>) => api(`${GUARD}/rollouts`, json('POST', b)),
  rolloutAction: (id: string, action: string, reason: string) => api(`${GUARD}/rollouts/${encodeURIComponent(id)}/${action}`, json('POST', { reason })),
  evaluate: () => api(`${GUARD}/rollouts/evaluate`, json('POST', {})),
  setPin: (b: { device_group: string; version: string | null; reason?: string }) => api(`${GUARD}/pins`, json('PUT', b)),
};

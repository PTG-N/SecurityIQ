'use client';

import { api } from '@/lib/api';
import { ACCESS } from '@/lib/access';

/**
 * Zero-trust access without VPN (decision 17 item 6, docs/agent/ZTA-BROKER.md):
 * access brokers, app connectors, the apps they serve and the broker access log.
 */
export interface ZtaBroker {
  broker_key: string; name: string; address: string; server_name: string; connector_address: string; connector_server_name: string;
  withdraw_within_seconds: number; enabled: boolean; device_id: string | null; certificate_sha256: string | null;
  registered_at: string | null; last_seen_at: string | null; policy_version: string | null; agent_version: string | null;
  last_stats: Record<string, number> | null; registration_expires_at: string | null; state: string;
}
export interface CreatedBroker extends ZtaBroker { registration_code: string; enrolment_token: string; enrolment_token_expires_at: string }
export interface ZtaLink { broker_id: string; state: string; links: number; since: string; last_error: string; connects: number }
export interface ZtaConnector {
  connector_key: string; name: string; enabled: boolean; device_id: string | null; registered_at: string | null; last_seen_at: string | null;
  config_version: string | null; agent_version: string | null; apps: string[]; registration_expires_at: string | null; state: string;
  last_health: { config_stale?: boolean; brokers?: ZtaLink[]; stats?: Record<string, number> } | null;
}
export interface CreatedConnector extends ZtaConnector { registration_code: string; enrolment_token: string; enrolment_token_expires_at: string }
export interface ZtaApp {
  app_key: string; name: string; hosts: string[]; ports: string[]; route: 'gateway' | 'broker'; enabled: boolean;
  connectors: Array<{ connector_key: string; state: string }>; available: boolean | null;
}
export interface ZtaOverview { brokers: ZtaBroker[]; connectors: ZtaConnector[]; apps: ZtaApp[] }
export interface ZtaAttempt {
  occurred_at: string; decision: string | null; reason: string | null; decided_by: string | null; user: string | null; mfa: boolean | null;
  laptop: string | null; app: string | null; target: string | null; broker: string | null; connector: string | null; rule: string | null;
  setup_ms: number | null; revoked_reason: string | null; reported_by: string; module: string | null;
}

const json = (body: unknown): RequestInit => ({ method: 'POST', body: JSON.stringify(body) });

export const zta = {
  overview: () => api<ZtaOverview>(`${ACCESS}/zta`),
  createBroker: (b: { broker_key: string; name?: string; address: string; server_name?: string; connector_address?: string;
    connector_server_name?: string; withdraw_within_seconds?: number }) => api<CreatedBroker>(`${ACCESS}/brokers`, json(b)),
  setBrokerEnabled: (key: string, enabled: boolean) => api(`${ACCESS}/brokers/${encodeURIComponent(key)}/enabled`, json({ enabled })),
  setBrokerWithdraw: (key: string, seconds: number) =>
    api(`${ACCESS}/brokers/${encodeURIComponent(key)}/withdraw`, json({ withdraw_within_seconds: seconds })),
  createConnector: (c: { connector_key: string; name?: string; apps: string[] }) => api<CreatedConnector>(`${ACCESS}/connectors`, json(c)),
  setConnectorApps: (key: string, apps: string[]) => api(`${ACCESS}/connectors/${encodeURIComponent(key)}/apps`, json({ apps })),
  setConnectorEnabled: (key: string, enabled: boolean) => api(`${ACCESS}/connectors/${encodeURIComponent(key)}/enabled`, json({ enabled })),
  accessLog: (limit = 200) => api<{ items: ZtaAttempt[] }>(`${ACCESS}/access-log?limit=${limit}`).then((r) => r.items),
};

/** Pill status for a broker or connector state. */
export function ztaStatus(state: string): string {
  if (state === 'online') return 'succeeded';
  if (state === 'awaiting_registration') return 'queued';
  if (state === 'disabled' || state === 'registration_expired') return 'revoked';
  if (state === 'no_broker_link' || state === 'config_stale') return 'unsupported';
  return 'failed';
}

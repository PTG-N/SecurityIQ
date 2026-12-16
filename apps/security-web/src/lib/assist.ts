'use client';

import { api } from '@/lib/api';

/** View-only remote assistance (decision 14, batch D2; docs/agent/REMOTE-ASSISTANCE.md). */
export const ASSIST = '/api/v1/assist';

export interface AssistSession {
  id: string; device_id: string; relay_key: string; technician_id: string; technician: string; reason: string; ticket: string | null;
  minutes: number; status: string; requires_approval: boolean; approved_by: string | null; decided_by: string | null;
  decided_at: string | null; decision_note: string | null; requested_at: string; issued_at: string | null; ends_at: string | null;
  command_id: string | null; end_command_id: string | null; consent: string | null; consent_at: string | null;
  started_at: string | null; ended_at: string | null; end_reason: string | null; frames: number | null; bytes: number | null;
  relay_stats: Record<string, unknown> | null; viewed_by: string[];
}
export interface AssistTile { x: number; y: number; w: number; h: number; seq: number; png: string }
export interface AssistFrames {
  session_id: string; status: string; state: string; end_reason?: string; width?: number; height?: number; seq?: number;
  frames?: number; tiles: AssistTile[];
}
export interface AssistSettings { require_second_approver: boolean; max_session_minutes: number; updated_by: string | null; updated_at: string | null }
export interface AssistRelay {
  gateway_key: string; viewer_url: string; relay_enabled: boolean; registered: boolean; state: string; last_seen_at: string | null;
  address: string | null; updated_by: string; updated_at: string;
}

const json = (method: string, body: unknown): RequestInit => ({ method, body: JSON.stringify(body) });

export const assist = {
  sessions: (limit = 100) => api<{ items: AssistSession[] }>(`${ASSIST}/sessions?limit=${limit}`).then((r) => r.items),
  request: (b: { device_id: string; reason: string; ticket?: string; minutes?: number }) => api<AssistSession>(`${ASSIST}/sessions`, json('POST', b)),
  approve: (id: string, note = '') => api<AssistSession>(`${ASSIST}/sessions/${id}/approve`, json('POST', { note })),
  reject: (id: string, note = '') => api<AssistSession>(`${ASSIST}/sessions/${id}/reject`, json('POST', { note })),
  end: (id: string) => api<AssistSession>(`${ASSIST}/sessions/${id}/end`, json('POST', {})),
  frames: (id: string, after: number) => api<AssistFrames>(`${ASSIST}/sessions/${id}/frames?after=${after}`),
  settings: () => api<AssistSettings>(`${ASSIST}/settings`),
  saveSettings: (s: { require_second_approver: boolean; max_session_minutes: number }) => api<AssistSettings>(`${ASSIST}/settings`, json('PUT', s)),
  relays: () => api<{ items: AssistRelay[] }>(`${ASSIST}/relays`).then((r) => r.items),
  saveRelay: (r: { gateway_key: string; viewer_url: string; enabled: boolean }) => api(`${ASSIST}/relays`, json('PUT', r)),
  publish: (device_group: string | null) => api<{ version: string; device_group: string | null }>(`${ASSIST}/publish`, json('POST', { device_group })),
};

/** Human wording for the session state. */
export function sessionState(s: AssistSession): string {
  switch (s.status) {
    case 'awaiting_approval': return 'Waiting for a second approver';
    case 'issued': return 'Asking the user';
    case 'active': return 'Sharing (view only)';
    case 'declined': return s.consent === 'timeout' ? 'User did not answer' : 'User declined';
    case 'rejected': return 'Approval refused';
    case 'cancelled': return 'Cancelled';
    case 'failed': return `Failed (${s.end_reason ?? 'unknown'})`;
    case 'ended': return `Ended (${(s.end_reason ?? '').replace(/_/g, ' ')})`;
    default: return s.status;
  }
}

/** Duration of the sharing part, in seconds. */
export function sharedSeconds(s: AssistSession): number | null {
  if (!s.started_at) return null;
  const end = s.ended_at ? Date.parse(s.ended_at) : Date.now();
  return Math.max(0, Math.round((end - Date.parse(s.started_at)) / 1000));
}

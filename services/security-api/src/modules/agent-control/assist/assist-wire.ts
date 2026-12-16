/**
 * View-only remote assistance (decision 14, batch D2,
 * docs/agent/REMOTE-ASSISTANCE.md): the dependency-free rules for session
 * requests, the command-key-signed relay document, the agent `assist`
 * section and how a session's state follows from the device's events, the
 * START command's result and the clock.
 *
 * The Go side is agent/securityiq-agent/internal/assistwire; the signing
 * bytes are pinned by the same golden vector in both.
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { lengthPrefixed } from '../wire/canonical';
import { checkDisplayText } from '../wire/catalogue';

export const ASSIST_RELAY_SIGNING_DOMAIN = 'securityiq-assist-relay-v1';
export const ASSIST_RELAY_FORMAT = 'securityiq.assist-relay/v1';
/** A relay document lives 2 minutes: a relay cut off from the control plane drops every session. */
export const RELAY_DOC_TTL_SECONDS = 120;
/** How often the relay should poll (END and the server timeout reach it within this). */
export const RELAY_POLL_SECONDS = 5;
/** The START command must reach the device within this (the agent caps commands at 15 minutes). */
export const START_LIFETIME_SECONDS = 600;
/** Consent timeout written into the agent section. */
export const CONSENT_TIMEOUT_SECONDS = 60;
/** Frames per second written into the agent section. */
export const MAX_FPS = 2;
/** After ends_at, the server marks the session ended (expired) and sends END. */
export const SERVER_GRACE_SECONDS = 60;
export const DEFAULT_MINUTES = 30;
export const MAX_MINUTES = 240;

export const ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
export const DEVICE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export const PRINCIPAL_RE = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}$/;
const VIEWER_URL_RE = /^https:\/\/[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$/;

export const END_REASONS = ['user_stop', 'technician_end', 'expired', 'relay_closed', 'policy_disabled', 'agent_stop', 'helper_exited', 'error'];
export const CONSENT_OUTCOMES = ['accepted', 'declined', 'timeout', 'no_user', 'error'];

export class AssistInputError extends Error {}

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);

/** Go assistwire.RelaySigningBytes. */
export function relaySigningBytes(gatewayId: string, version: string, issuedAt: number, expiresAt: number, document: Buffer): Buffer {
  return lengthPrefixed([
    ASSIST_RELAY_SIGNING_DOMAIN, gatewayId, version, String(issuedAt), String(expiresAt),
    createHash('sha256').update(document).digest('hex'),
  ]);
}

/** Golden vector, also pinned in Go (assistwire.GoldenRelaySigningBytes). */
export const GOLDEN_RELAY = {
  gatewayId: 'gw-1', version: '7', issuedAt: 1765195200, expiresAt: 1765195320,
  document: Buffer.from('{"format":"securityiq.assist-relay/v1"}'),
};
export const GOLDEN_RELAY_BYTES = '26:securityiq-assist-relay-v1\n4:gw-1\n1:7\n10:1765195200\n10:1765195320\n'
  + '64:913b012f5f36fbded60b49d729061f07ca326eb21c9005737f065e13f234a777\n';

export interface RequestInput { device_id: string; relay: string | null; reason: string; ticket: string | null; minutes: number }

/** A session request from the console. reason and ticket are shown to the user: display_text only. */
export function parseRequestInput(body: unknown, maxMinutes: number): RequestInput {
  if (!isObj(body)) throw new AssistInputError('body must be an object');
  const device = body.device_id;
  if (typeof device !== 'string' || !DEVICE_ID_RE.test(device)) throw new AssistInputError('device_id is required');
  const reason = typeof body.reason === 'string' ? body.reason.trim() : '';
  const rErr = checkDisplayText(reason);
  if (rErr) throw new AssistInputError(`reason: ${rErr} (it is shown to the user)`);
  let ticket: string | null = null;
  if (body.ticket !== undefined && body.ticket !== null && body.ticket !== '') {
    ticket = String(body.ticket).trim();
    const tErr = checkDisplayText(ticket);
    if (tErr) throw new AssistInputError(`ticket: ${tErr}`);
  }
  let relay: string | null = null;
  if (body.relay !== undefined && body.relay !== null && body.relay !== '') {
    if (typeof body.relay !== 'string' || !ID_RE.test(body.relay)) throw new AssistInputError('relay must be a gateway key');
    relay = body.relay;
  }
  const cap = Math.min(Math.max(1, Math.floor(maxMinutes)), MAX_MINUTES);
  const raw = body.minutes === undefined || body.minutes === null || body.minutes === '' ? Math.min(DEFAULT_MINUTES, cap) : Number(body.minutes);
  if (!Number.isInteger(raw) || raw < 1 || raw > cap) throw new AssistInputError(`minutes must be 1-${cap}`);
  return { device_id: device, relay, reason, ticket, minutes: raw };
}

export interface SettingsInput { require_second_approver: boolean; max_session_minutes: number }

export function parseSettingsInput(body: unknown): SettingsInput {
  if (!isObj(body)) throw new AssistInputError('body must be an object');
  const m = body.max_session_minutes === undefined ? 60 : Number(body.max_session_minutes);
  if (!Number.isInteger(m) || m < 1 || m > MAX_MINUTES) throw new AssistInputError(`max_session_minutes must be 1-${MAX_MINUTES}`);
  if (body.require_second_approver !== undefined && typeof body.require_second_approver !== 'boolean') {
    throw new AssistInputError('require_second_approver must be true or false');
  }
  return { require_second_approver: body.require_second_approver === true, max_session_minutes: m };
}

export interface RelayInput { gateway_key: string; viewer_url: string; enabled: boolean }

export function parseRelayInput(body: unknown): RelayInput {
  if (!isObj(body)) throw new AssistInputError('body must be an object');
  if (typeof body.gateway_key !== 'string' || !ID_RE.test(body.gateway_key)) throw new AssistInputError('gateway_key is required');
  if (typeof body.viewer_url !== 'string' || !VIEWER_URL_RE.test(body.viewer_url)) {
    throw new AssistInputError('viewer_url must be https://host[:port] (the relay\'s viewer listener)');
  }
  const port = Number(/:(\d+)$/.exec(body.viewer_url)?.[1] ?? 443);
  if (port < 1 || port > 65535) throw new AssistInputError('viewer_url has a bad port');
  return { gateway_key: body.gateway_key, viewer_url: body.viewer_url, enabled: body.enabled !== false };
}

/** A viewer token for one session; the relay learns only its SHA-256. */
export function newViewerToken(): { token: string; sha256: string } {
  const token = randomBytes(32).toString('hex');
  return { token, sha256: createHash('sha256').update(token).digest('hex') };
}

export function tokenMatches(token: unknown, sha: string | null): boolean {
  if (typeof token !== 'string' || !sha || !/^[0-9a-f]{64}$/.test(sha)) return false;
  const a = createHash('sha256').update(token).digest();
  return timingSafeEqual(a, Buffer.from(sha, 'hex'));
}

export interface RelayGatewayRow {
  gateway_key: string; address: string; server_name: string; certificate_pem: string | null; device_id: string | null;
  gateway_enabled: boolean; relay_enabled: boolean;
}

/** The agent `assist` section (CONTRACTS.md): enabled with every usable relay. */
export function agentAssistSection(relays: RelayGatewayRow[], maxMinutes: number) {
  const usable = relays.filter((r) => r.relay_enabled && r.gateway_enabled && r.device_id && r.certificate_pem);
  return {
    enabled: usable.length > 0,
    relays: usable.slice(0, 8).map((r) => ({ id: r.gateway_key, address: r.address, server_name: r.server_name, certificate_pem: r.certificate_pem })),
    max_fps: MAX_FPS,
    consent_timeout_seconds: CONSENT_TIMEOUT_SECONDS,
    max_session_minutes: Math.min(Math.max(1, maxMinutes), MAX_MINUTES),
  };
}

export interface OpenSessionRow { id: string; device_id: string; technician: string; ends_at: string | Date; viewer_token_sha256: string; certs: string[] | null }

/** The relay document for one gateway: open sessions with a device certificate, not past ends_at. */
export function buildRelayDocument(gatewayKey: string, sessions: OpenSessionRow[], now: Date) {
  const issuedAt = Math.floor(now.getTime() / 1000);
  const expiresAt = issuedAt + RELAY_DOC_TTL_SECONDS;
  const list = sessions
    .map((s) => ({
      session_id: s.id, device_id: s.device_id, cert_sha256: (s.certs ?? []).filter((c) => /^[0-9a-f]{64}$/.test(c)),
      technician: s.technician, ends_at: Math.floor(new Date(s.ends_at).getTime() / 1000), viewer_token_sha256: s.viewer_token_sha256,
    }))
    .filter((s) => s.cert_sha256.length > 0 && s.ends_at > issuedAt && /^[0-9a-f]{64}$/.test(s.viewer_token_sha256))
    .sort((a, b) => a.session_id.localeCompare(b.session_id));
  const version = String(now.getTime());
  const document = Buffer.from(JSON.stringify({
    format: ASSIST_RELAY_FORMAT, gateway_id: gatewayKey, version, issued_at: issuedAt, expires_at: expiresAt, sessions: list,
  }));
  return { document, version, issuedAt, expiresAt, sessions: list.length };
}

export interface SessionFacts {
  status: string;
  ends_at: string | Date | null;
  issued_at: string | Date | null;
  end_command_id: string | null;
  consent: string | null;
}
export interface CommandFacts { status: string; result: any; finished_at?: string | Date | null }
export interface EventFacts { event_type: string; occurred_at: string | Date; raw_event: any }

export interface SessionUpdate {
  status?: string; consent?: string; consent_at?: Date; started_at?: Date; ended_at?: Date; end_reason?: string;
  frames?: number; bytes?: number;
  /** The server timeout: send END now. */
  sendEnd?: boolean;
}

const asDate = (v: string | Date | null | undefined) => (v ? new Date(v) : null);

/**
 * What a session's row should become, from the device's events (its own
 * account), the START command's result, and the clock (the server
 * timeout). Pure; the service applies it.
 */
export function reconcileSession(s: SessionFacts, cmd: CommandFacts | null, evs: EventFacts[], now: Date): SessionUpdate {
  if (!['issued', 'active'].includes(s.status)) return {};
  const u: SessionUpdate = {};
  const consent = evs.find((e) => e.event_type === 'assist_session_consent');
  const start = evs.find((e) => e.event_type === 'assist_session_start');
  const end = evs.find((e) => e.event_type === 'assist_session_end');
  const outcome = consent && CONSENT_OUTCOMES.includes(consent.raw_event?.outcome) ? consent.raw_event.outcome : null;
  if (outcome && !s.consent) {
    u.consent = outcome;
    u.consent_at = new Date(consent!.occurred_at);
  }
  if (outcome && outcome !== 'accepted') {
    return { ...u, status: ['declined', 'timeout'].includes(outcome) ? 'declined' : 'failed', ended_at: new Date(consent!.occurred_at),
      end_reason: outcome, frames: 0, bytes: 0 };
  }
  if (start && s.status === 'issued') {
    u.status = 'active';
    u.started_at = new Date(start.occurred_at);
  }
  if (end) {
    const reason = END_REASONS.includes(end.raw_event?.reason) ? end.raw_event.reason : 'error';
    return { ...u, status: outcome === 'accepted' || start ? 'ended' : 'failed', ended_at: new Date(end.occurred_at), end_reason: reason,
      frames: Number(end.raw_event?.frames ?? 0) || 0, bytes: Number(end.raw_event?.bytes ?? 0) || 0 };
  }
  // The command's own final result (the events may have been lost).
  if (cmd && ['succeeded', 'failed', 'rejected', 'unsupported', 'expired'].includes(cmd.status)) {
    const out = cmd.result?.output ?? {};
    const at = asDate(cmd.finished_at) ?? now;
    if (cmd.status === 'succeeded') {
      return { ...u, status: 'ended', ended_at: at, end_reason: END_REASONS.includes(out.end_reason) ? out.end_reason : 'error',
        frames: Number(out.frames ?? 0) || 0, bytes: Number(out.bytes ?? 0) || 0 };
    }
    const c = CONSENT_OUTCOMES.includes(out.consent) ? out.consent : null;
    if (c && !s.consent && !u.consent) {
      u.consent = c;
      u.consent_at = at;
    }
    return { ...u, status: c === 'declined' || c === 'timeout' ? 'declined' : 'failed', ended_at: at,
      end_reason: c && c !== 'accepted' ? c : (END_REASONS.includes(out.end_reason) ? out.end_reason : `command_${cmd.status}`),
      frames: Number(out.frames ?? 0) || 0, bytes: Number(out.bytes ?? 0) || 0 };
  }
  // Server timeout: past ends_at plus grace, the device never said it ended.
  const ends = asDate(s.ends_at);
  if (ends && now.getTime() > ends.getTime() + SERVER_GRACE_SECONDS * 1000) {
    return { ...u, status: 'ended', ended_at: now, end_reason: 'expired', sendEnd: !s.end_command_id };
  }
  return u;
}

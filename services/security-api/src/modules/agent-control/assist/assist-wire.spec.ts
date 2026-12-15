import { createHash } from 'node:crypto';
import { SIGNING_DOMAINS, hasSigningDomain } from '../wire/canonical';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import {
  AssistInputError, GOLDEN_RELAY, GOLDEN_RELAY_BYTES, RELAY_DOC_TTL_SECONDS, SERVER_GRACE_SECONDS, agentAssistSection, buildRelayDocument,
  newViewerToken, parseRelayInput, parseRequestInput, parseSettingsInput, reconcileSession, relaySigningBytes, tokenMatches,
} from './assist-wire';

function repoFile(rel: string): string | null {
  let dir = __dirname;
  for (let i = 0; i < 10; i++) {
    if (existsSync(join(dir, 'proto')) && existsSync(join(dir, 'agent'))) return join(dir, rel);
    dir = dirname(dir);
  }
  return null;
}

describe('relay document signing (Go assistwire)', () => {
  it('matches the golden vector pinned in Go', () => {
    const g = GOLDEN_RELAY;
    expect(relaySigningBytes(g.gatewayId, g.version, g.issuedAt, g.expiresAt, g.document).toString('utf8')).toBe(GOLDEN_RELAY_BYTES);
    // The command key signs it only because its domain is on the closed list.
    expect(SIGNING_DOMAINS).toContain('securityiq-assist-relay-v1');
    expect(hasSigningDomain(relaySigningBytes(g.gatewayId, g.version, g.issuedAt, g.expiresAt, g.document))).toBe(true);
    const go = repoFile('agent/securityiq-agent/internal/assistwire/session.go');
    if (go) expect(readFileSync(go, 'utf8')).toContain(createHash('sha256').update(g.document).digest('hex'));
  });

  it('builds a short-lived document of open sessions with a device certificate', () => {
    const now = new Date(1765195200_000);
    const sha = 'ab'.repeat(32);
    const b = buildRelayDocument('gw-pilot', [
      { id: 's2', device_id: 'DEV-2', technician: 't@x.example', ends_at: new Date(now.getTime() + 60_000), viewer_token_sha256: sha, certs: ['cd'.repeat(32)] },
      { id: 's1', device_id: 'DEV-1', technician: 't@x.example', ends_at: new Date(now.getTime() + 60_000), viewer_token_sha256: sha, certs: [] },
      { id: 's3', device_id: 'DEV-3', technician: 't@x.example', ends_at: new Date(now.getTime() - 1000), viewer_token_sha256: sha, certs: ['cd'.repeat(32)] },
    ], now);
    const d = JSON.parse(b.document.toString('utf8'));
    expect(d.format).toBe('securityiq.assist-relay/v1');
    expect(d.expires_at - d.issued_at).toBe(RELAY_DOC_TTL_SECONDS);
    expect(d.sessions.map((s: any) => s.session_id)).toEqual(['s2']);
    expect(Object.keys(d.sessions[0]).sort()).toEqual(['cert_sha256', 'device_id', 'ends_at', 'session_id', 'technician', 'viewer_token_sha256']);
  });
});

describe('inputs', () => {
  it('a request needs a device and a reason the user can read; minutes within the tenant cap', () => {
    expect(parseRequestInput({ device_id: 'DEV-1', reason: 'Printer queue stuck' }, 60)).toEqual(
      { device_id: 'DEV-1', relay: null, reason: 'Printer queue stuck', ticket: null, minutes: 30 });
    expect(parseRequestInput({ device_id: 'DEV-1', reason: 'x', minutes: 5, ticket: 'INC-1', relay: 'gw-pilot' }, 10).minutes).toBe(5);
    for (const bad of [
      { reason: 'x' }, { device_id: 'DEV-1' }, { device_id: 'DEV-1', reason: 'click Yes‮' }, { device_id: 'DEV-1', reason: '<b>' },
      { device_id: 'DEV-1', reason: 'x', minutes: 61 }, { device_id: 'DEV-1', reason: 'x', minutes: 0 }, { device_id: 'DEV-1', reason: 'x', ticket: 'a\nb' },
      { device_id: 'DEV-1', reason: 'x', relay: 'Bad Relay' },
    ]) {
      expect(() => parseRequestInput(bad, 60)).toThrow(AssistInputError);
    }
  });
  it('settings and relays', () => {
    expect(parseSettingsInput({ require_second_approver: true, max_session_minutes: 15 })).toEqual({ require_second_approver: true, max_session_minutes: 15 });
    expect(() => parseSettingsInput({ max_session_minutes: 241 })).toThrow(AssistInputError);
    expect(() => parseSettingsInput({ require_second_approver: 'yes' })).toThrow(AssistInputError);
    expect(parseRelayInput({ gateway_key: 'gw-pilot', viewer_url: 'https://access-gateway:8445' }).enabled).toBe(true);
    for (const viewer_url of ['http://x:1', 'https://x/path', 'https://user@x', 'https://x:99999']) {
      expect(() => parseRelayInput({ gateway_key: 'gw-pilot', viewer_url })).toThrow(AssistInputError);
    }
  });
  it('the viewer token is random and only its hash is compared', () => {
    const a = newViewerToken();
    const b = newViewerToken();
    expect(a.token).not.toBe(b.token);
    expect(a.sha256).toBe(createHash('sha256').update(a.token).digest('hex'));
    expect(tokenMatches(a.token, a.sha256)).toBe(true);
    expect(tokenMatches(b.token, a.sha256)).toBe(false);
    expect(tokenMatches(a.token, null)).toBe(false);
  });
});

describe('the agent section', () => {
  it('lists only enabled, registered relays; there is no control key', () => {
    const s = agentAssistSection([
      { gateway_key: 'gw-1', address: '10.0.0.5:8444', server_name: 'gw', certificate_pem: 'PEM', device_id: 'D', gateway_enabled: true, relay_enabled: true },
      { gateway_key: 'gw-2', address: '10.0.0.6:8444', server_name: 'gw', certificate_pem: null, device_id: null, gateway_enabled: true, relay_enabled: true },
      { gateway_key: 'gw-3', address: '10.0.0.7:8444', server_name: 'gw', certificate_pem: 'PEM', device_id: 'D', gateway_enabled: true, relay_enabled: false },
    ], 45);
    expect(s.enabled).toBe(true);
    expect(s.relays.map((r) => r.id)).toEqual(['gw-1']);
    expect(Object.keys(s).sort()).toEqual(['consent_timeout_seconds', 'enabled', 'max_fps', 'max_session_minutes', 'relays']);
    expect(s.max_session_minutes).toBe(45);
    expect(agentAssistSection([], 60).enabled).toBe(false);
  });
});

describe('reconcileSession', () => {
  const now = new Date('2026-12-15T10:00:00Z');
  const issued = { status: 'issued', ends_at: new Date(now.getTime() + 600_000), issued_at: now, end_command_id: null, consent: null };
  const ev = (event_type: string, raw_event: any, at = now) => ({ event_type, raw_event, occurred_at: at });

  it('waits while the user decides', () => {
    expect(reconcileSession(issued, { status: 'accepted', result: null }, [], now)).toEqual({});
  });
  it('declined or timed out: nothing shared', () => {
    for (const outcome of ['declined', 'timeout']) {
      expect(reconcileSession(issued, null, [ev('assist_session_consent', { outcome })], now))
        .toMatchObject({ status: 'declined', consent: outcome, end_reason: outcome, frames: 0 });
    }
    expect(reconcileSession(issued, null, [ev('assist_session_consent', { outcome: 'no_user' })], now)).toMatchObject({ status: 'failed', consent: 'no_user' });
  });
  it('accepted and started, then ended with the device reason', () => {
    const started = reconcileSession(issued, null, [ev('assist_session_consent', { outcome: 'accepted' }), ev('assist_session_start', {})], now);
    expect(started).toMatchObject({ status: 'active', consent: 'accepted' });
    const ended = reconcileSession({ ...issued, status: 'active', consent: 'accepted' }, null,
      [ev('assist_session_consent', { outcome: 'accepted' }), ev('assist_session_start', {}), ev('assist_session_end', { reason: 'user_stop', frames: 12, bytes: 3456 })], now);
    expect(ended).toMatchObject({ status: 'ended', end_reason: 'user_stop', frames: 12, bytes: 3456 });
    expect(reconcileSession({ ...issued, status: 'active' }, null, [ev('assist_session_start', {}), ev('assist_session_end', { reason: 'rm -rf' })], now))
      .toMatchObject({ end_reason: 'error' });
  });
  it('falls back on the command result, and on its rejection', () => {
    expect(reconcileSession(issued, { status: 'rejected', result: { detail: 'command s already executed' } }, [], now))
      .toMatchObject({ status: 'failed', end_reason: 'command_rejected' });
    expect(reconcileSession(issued, { status: 'failed', result: { output: { consent: 'declined' } } }, [], now))
      .toMatchObject({ status: 'declined', consent: 'declined' });
    expect(reconcileSession({ ...issued, status: 'active' }, { status: 'succeeded', result: { output: { end_reason: 'expired', frames: 3 } } }, [], now))
      .toMatchObject({ status: 'ended', end_reason: 'expired', frames: 3 });
  });
  it('the server timeout ends an overdue session and sends END once', () => {
    const late = new Date(issued.ends_at.getTime() + (SERVER_GRACE_SECONDS + 1) * 1000);
    expect(reconcileSession({ ...issued, status: 'active' }, { status: 'accepted', result: null }, [], late))
      .toMatchObject({ status: 'ended', end_reason: 'expired', sendEnd: true });
    expect(reconcileSession({ ...issued, status: 'active', end_command_id: 'x' }, null, [], late).sendEnd).toBe(false);
    expect(reconcileSession({ ...issued, status: 'ended' }, null, [], late)).toEqual({});
  });
});

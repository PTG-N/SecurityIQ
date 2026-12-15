import {
  BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException, ServiceUnavailableException,
} from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { X509Certificate } from 'node:crypto';
import { request as httpsRequest } from 'node:https';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../../common/audit/audit.service';
import { Tenant } from '../../../entities';
import { AgentCommandService, CommandRefusedError } from '../agent-command.service';
import { AgentPolicyService } from '../agent-policy.service';
import { AgentDeviceContext, bindTenant, returningRows, withTenant } from '../agent-tenancy';
import { CommandKeyService, CommandKeyUnavailableError } from '../keys/command-key.service';
import {
  ACTIVE_AGENT_SQL, ADD_VIEWER_SQL, APPLY_UPDATE_SQL, COMMAND_SQL, DECIDE_SQL, GATEWAY_EXISTS_SQL, GET_SESSION_SQL, GET_SETTINGS_SQL,
  INSERT_SESSION_SQL, LIST_RELAYS_SQL, LIST_SESSIONS_SQL, MARK_ISSUED_SQL, OPEN_SESSIONS_FOR_RELAY_SQL, OPEN_SESSIONS_SQL,
  RELAY_FOR_DEVICE_SQL, RELAY_SEEN_SQL, SESSION_EVENTS_SQL, SET_END_COMMAND_SQL, SET_RELAY_STATS_SQL, UPSERT_RELAY_SQL,
  UPSERT_SETTINGS_SQL, USER_EMAIL_SQL,
} from './assist-sql';
import {
  AssistInputError, ID_RE, PRINCIPAL_RE, RELAY_POLL_SECONDS, RelayGatewayRow, SessionUpdate, START_LIFETIME_SECONDS,
  agentAssistSection, buildRelayDocument, newViewerToken, parseRelayInput, parseRequestInput, parseSettingsInput, reconcileSession,
  relaySigningBytes,
} from './assist-wire';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);

function badRequest<T>(fn: () => T): T {
  try {
    return fn();
  } catch (err) {
    if (err instanceof AssistInputError) throw new BadRequestException(err.message);
    throw err;
  }
}

export interface Actor { userId: string; tenantId: string; email?: string }

/** What the console shows of a session (never the viewer token). */
function view(row: any) {
  if (!row) return row;
  const { viewer_token: _t, ...rest } = row;
  return rest;
}

/**
 * View-only remote assistance on the control plane (decision 14, batch D2;
 * docs/agent/REMOTE-ASSISTANCE.md): session requests (assist:request), the
 * optional second approval (response:approve, a different person), the
 * signed START/END commands, the relay document, frames for the requesting
 * technician through the relay, audit of every step and the server-side
 * timeout. No frame is stored here.
 */
@Injectable()
export class AssistService {
  private readonly logger = new Logger('assist');

  constructor(
    private readonly audit: AuditService,
    private readonly commands: AgentCommandService,
    private readonly policies: AgentPolicyService,
    private readonly keys: CommandKeyService,
    @InjectDataSource() private readonly dataSource?: DataSource,
  ) {}

  // ── settings and relays ─────────────────────────────────────────────────

  async settings(m: EntityManager, tenantId: string) {
    const [row] = (await m.query(GET_SETTINGS_SQL, [tenantId])) ?? [];
    return row ?? { require_second_approver: false, max_session_minutes: 60, updated_by: null, updated_at: null };
  }

  async saveSettings(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const s = badRequest(() => parseSettingsInput(body));
    const [row] = returningRows(await m.query(UPSERT_SETTINGS_SQL, [tenantId, s.require_second_approver, s.max_session_minutes, actor]));
    await this.audit.append(m, { tenantId, actor, action: 'assist.settings_saved', targetType: 'assist_setting', targetId: tenantId, payload: s });
    return row;
  }

  async relays(m: EntityManager, tenantId: string) {
    const rows: any[] = (await m.query(LIST_RELAYS_SQL, [tenantId])) ?? [];
    return rows.map((r) => ({ ...r, certificate_pem: undefined, registered: !!r.device_id && !!r.certificate_pem,
      state: !r.relay_enabled ? 'disabled' : r.last_seen_at && Date.now() - new Date(r.last_seen_at).getTime() < 60_000 ? 'online' : 'offline' }));
  }

  async saveRelay(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const r = badRequest(() => parseRelayInput(body));
    if (!((await m.query(GATEWAY_EXISTS_SQL, [tenantId, r.gateway_key])) ?? []).length) {
      throw new BadRequestException(`No access gateway ${r.gateway_key}: create and register it under Access first.`);
    }
    const [row] = returningRows(await m.query(UPSERT_RELAY_SQL, [tenantId, r.gateway_key, r.viewer_url, r.enabled, actor]));
    await this.audit.append(m, { tenantId, actor, action: 'assist.relay_saved', targetType: 'assist_relay', targetId: r.gateway_key, payload: r });
    return row;
  }

  async agentSection(m: EntityManager, tenantId: string) {
    const relays: RelayGatewayRow[] = (await m.query(LIST_RELAYS_SQL, [tenantId])) ?? [];
    const s = await this.settings(m, tenantId);
    return agentAssistSection(relays, Number(s.max_session_minutes));
  }

  /** Publish the next policy version for a device group with the generated `assist` section (other sections kept). */
  async publish(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const b = isObj(body) ? body : {};
    const group = typeof b.device_group === 'string' && b.device_group ? b.device_group : null;
    const section = await this.agentSection(m, tenantId);
    const current = await this.policies.targetFor(m, tenantId, group);
    const sections: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(current?.sections ?? {})) sections[k] = v;
    sections.assist = section;
    const policy = await this.policies.publish(m, tenantId, actor, sections, group);
    await this.audit.append(m, { tenantId, actor, action: 'assist.section_published', targetType: 'agent_policy', targetId: String(policy.version),
      payload: { device_group: group, assist: { ...section, relays: section.relays.map((r) => r.id) } } });
    return { version: String(policy.version), device_group: group, assist: { ...section, relays: section.relays.map((r) => ({ ...r, certificate_pem: undefined })) } };
  }

  // ── sessions ────────────────────────────────────────────────────────────

  private async technicianEmail(m: EntityManager, a: Actor): Promise<string> {
    let email = a.email ?? '';
    if (!PRINCIPAL_RE.test(email)) {
      const [u] = (await m.query(USER_EMAIL_SQL, [a.tenantId, a.userId])) ?? [];
      email = u?.email ?? '';
    }
    if (!PRINCIPAL_RE.test(email)) throw new BadRequestException('Your account has no e-mail address the user can recognise in the prompt.');
    return email;
  }

  async list(m: EntityManager, tenantId: string, q: { limit?: number; device?: string; status?: string }) {
    await this.reconcileTenant(m, tenantId, 'assist-read');
    const n = Math.min(Math.max(Number.isFinite(q.limit) ? Math.floor(q.limit as number) : 100, 1), 500);
    return ((await m.query(LIST_SESSIONS_SQL, [tenantId, n, q.device ?? '', q.status ?? ''])) ?? []).map(view);
  }

  private async load(m: EntityManager, tenantId: string, id: string) {
    if (!UUID_RE.test(id)) throw new BadRequestException('bad session id');
    const [row] = (await m.query(GET_SESSION_SQL, [tenantId, id])) ?? [];
    if (!row) throw new NotFoundException(`No session ${id}.`);
    return row;
  }

  async get(m: EntityManager, tenantId: string, id: string) {
    const row = await this.load(m, tenantId, id);
    if (['issued', 'active'].includes(row.status)) await this.reconcileOne(m, tenantId, row, 'assist-read');
    return view(await this.load(m, tenantId, id));
  }

  /** POST sessions: a technician (assist:request) asks to view one device. */
  async request(m: EntityManager, a: Actor, body: unknown) {
    const s = await this.settings(m, a.tenantId);
    const r = badRequest(() => parseRequestInput(body, Number(s.max_session_minutes)));
    const technician = await this.technicianEmail(m, a);
    if (!((await m.query(ACTIVE_AGENT_SQL, [a.tenantId, r.device_id])) ?? []).length) {
      throw new BadRequestException(`Device ${r.device_id} has no active SecurityIQ agent.`);
    }
    const relays: any[] = ((await m.query(LIST_RELAYS_SQL, [a.tenantId])) ?? [])
      .filter((x: any) => x.relay_enabled && x.gateway_enabled && x.device_id && x.certificate_pem);
    const relay = r.relay ? relays.find((x) => x.gateway_key === r.relay) : relays[0];
    if (!relay) throw new BadRequestException(r.relay ? `Relay ${r.relay} is not enabled and registered.` : 'No remote-assistance relay is set up.');
    const requires = s.require_second_approver === true;
    const [row] = returningRows(await m.query(INSERT_SESSION_SQL, [a.tenantId, r.device_id, relay.gateway_key, a.userId, technician,
      r.reason, r.ticket, r.minutes, 'awaiting_approval', requires]));
    await this.audit.append(m, { tenantId: a.tenantId, actor: a.userId, action: 'assist.session_requested', targetType: 'assist_session',
      targetId: row.id, payload: { device_id: r.device_id, technician, reason: r.reason, ticket: r.ticket, minutes: r.minutes,
        relay: relay.gateway_key, requires_approval: requires } });
    if (requires) return view(row);
    return view(await this.issue(m, a.tenantId, row, a.userId));
  }

  /** Sign and queue START_ASSIST_SESSION; mark the session issued. */
  private async issue(m: EntityManager, tenantId: string, row: any, actor: string) {
    // The session's hard end counts from now: the consent wait is part of it.
    const endsAt = new Date(Date.now() + Number(row.minutes) * 60_000);
    const tok = newViewerToken();
    const params: Record<string, string> = {
      sessionId: row.id, relayId: row.relay_key, technician: row.technician, reason: row.reason,
      endsAt: String(Math.floor(endsAt.getTime() / 1000)),
    };
    if (row.ticket) params.ticket = row.ticket;
    let command;
    try {
      command = await this.commands.issue(m, { tenantId, deviceId: row.device_id, type: 'START_ASSIST_SESSION', params,
        lifetimeSeconds: START_LIFETIME_SECONDS, actor });
    } catch (err) {
      if (err instanceof CommandRefusedError) throw new BadRequestException(err.message);
      if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
      throw err;
    }
    const [issued] = returningRows(await m.query(MARK_ISSUED_SQL, [tenantId, row.id, command.id, endsAt, tok.token, tok.sha256]));
    if (!issued) throw new ConflictException('The session changed while it was being issued.');
    return issued;
  }

  /** A different person with response:approve approves (or rejects) a session that needs it. */
  async decide(m: EntityManager, a: Actor, id: string, approve: boolean, body: unknown) {
    const row = await this.load(m, a.tenantId, id);
    if (row.status !== 'awaiting_approval' || !row.requires_approval) throw new ConflictException(`Session ${id} is not awaiting approval.`);
    if (row.technician_id === a.userId) throw new ForbiddenException('The technician cannot approve their own session.');
    const note = String(isObj(body) ? body.note ?? '' : '').trim().slice(0, 2000) || null;
    const [d] = returningRows(await m.query(DECIDE_SQL, [a.tenantId, id, a.userId, note, approve ? 'awaiting_approval' : 'rejected']));
    if (!d) throw new ConflictException(`Session ${id} changed.`);
    await this.audit.append(m, { tenantId: a.tenantId, actor: a.userId, action: approve ? 'assist.session_approved' : 'assist.session_rejected',
      targetType: 'assist_session', targetId: id, payload: { note, technician: row.technician, device_id: row.device_id } });
    if (!approve) return view(d);
    return view(await this.issue(m, a.tenantId, d, a.userId));
  }

  /** END_ASSIST_SESSION (no approval: it only ends access). */
  async end(m: EntityManager, a: Actor, id: string) {
    const row = await this.load(m, a.tenantId, id);
    if (row.status === 'awaiting_approval') {
      const [c] = returningRows(await m.query(DECIDE_SQL, [a.tenantId, id, a.userId, 'cancelled before approval', 'cancelled']));
      await this.audit.append(m, { tenantId: a.tenantId, actor: a.userId, action: 'assist.session_cancelled', targetType: 'assist_session', targetId: id });
      return view(c ?? row);
    }
    if (!['issued', 'active'].includes(row.status)) throw new ConflictException(`Session ${id} has already ${row.status}.`);
    const c = await this.sendEnd(m, a.tenantId, row, a.userId);
    await this.audit.append(m, { tenantId: a.tenantId, actor: a.userId, action: 'assist.session_end_requested', targetType: 'assist_session',
      targetId: id, payload: { command_id: c?.id ?? row.end_command_id } });
    return view(await this.load(m, a.tenantId, id));
  }

  private async sendEnd(m: EntityManager, tenantId: string, row: any, actor: string) {
    if (row.end_command_id) return null;
    const c = await this.commands.issue(m, { tenantId, deviceId: row.device_id, type: 'END_ASSIST_SESSION', params: { sessionId: row.id }, actor });
    await m.query(SET_END_COMMAND_SQL, [tenantId, row.id, c.id]);
    return c;
  }

  /**
   * GET sessions/:id/frames: the tiles changed after `after`, from the
   * relay, for the technician who requested the session only. The first
   * view by each user is audited.
   */
  async frames(m: EntityManager, a: Actor, id: string, after: number) {
    const row = await this.load(m, a.tenantId, id);
    if (row.technician_id !== a.userId) throw new ForbiddenException('Only the technician who requested this session can view it.');
    if (['issued', 'active'].includes(row.status)) await this.reconcileOne(m, a.tenantId, row, 'assist-read');
    const cur = await this.load(m, a.tenantId, id);
    if (!['issued', 'active'].includes(cur.status) || !cur.viewer_token) {
      return { session_id: id, status: cur.status, state: 'ended', end_reason: cur.end_reason, tiles: [] };
    }
    if (returningRows(await m.query(ADD_VIEWER_SQL, [a.tenantId, id, a.userId])).length) {
      await this.audit.append(m, { tenantId: a.tenantId, actor: a.userId, action: 'assist.session_viewed', targetType: 'assist_session',
        targetId: id, payload: { device_id: cur.device_id } });
    }
    const relays: any[] = (await m.query(LIST_RELAYS_SQL, [a.tenantId])) ?? [];
    const relay = relays.find((r) => r.gateway_key === cur.relay_key);
    if (!relay?.certificate_pem || !relay.viewer_url) throw new ServiceUnavailableException(`Relay ${cur.relay_key} is not reachable.`);
    const v = await fetchRelayView(relay.viewer_url, relay.certificate_pem, id, cur.viewer_token, Math.max(0, Math.floor(after) || 0));
    return { session_id: id, status: cur.status, ...v };
  }

  // ── relay route (agent-authenticated gateway device) ───────────────────

  private db(): DataSource {
    if (!this.dataSource) throw new ServiceUnavailableException('No database.');
    return this.dataSource;
  }

  /** POST assist-relay/session: the signed relay document; records the relay's per-session counters. */
  async relaySession(device: AgentDeviceContext, body: unknown) {
    if (!isObj(body)) throw new BadRequestException('body must be an object');
    const key = body.gateway_id;
    if (typeof key !== 'string' || !ID_RE.test(key)) throw new BadRequestException('gateway_id is required');
    const stats = isObj(body.sessions) ? body.sessions : {};
    return withTenant(this.db(), device.tenantId, async (m) => {
      const [r] = (await m.query(RELAY_FOR_DEVICE_SQL, [device.tenantId, key, device.deviceId])) ?? [];
      if (!r) throw new ForbiddenException('This device is not an assist relay.');
      if (!r.relay_enabled || !r.gateway_enabled) throw new ForbiddenException('This relay is disabled.');
      let n = 0;
      for (const [sid, st] of Object.entries(stats)) {
        if (n++ >= 1000 || !UUID_RE.test(sid) || !isObj(st)) continue;
        const clean = {
          state: String(st.state ?? '').slice(0, 16), end_reason: String(st.end_reason ?? '').slice(0, 32),
          started_at: String(st.started_at ?? '').slice(0, 32), ended_at: String(st.ended_at ?? '').slice(0, 32),
          frames: Number(st.frames) || 0, bytes: Number(st.bytes) || 0, viewer_fetches: Number(st.viewer_fetches) || 0,
          reported_at: new Date().toISOString(),
        };
        await m.query(SET_RELAY_STATS_SQL, [device.tenantId, sid, key, JSON.stringify(clean)]);
      }
      const sessions = (await m.query(OPEN_SESSIONS_FOR_RELAY_SQL, [device.tenantId, key])) ?? [];
      const built = buildRelayDocument(key, sessions, new Date());
      let signature: Buffer;
      try {
        const { signer } = await this.keys.signerForDevice(m, device.tenantId, device.deviceId);
        signature = await signer.sign(relaySigningBytes(key, built.version, built.issuedAt, built.expiresAt, built.document));
      } catch (err) {
        if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
        throw err;
      }
      await m.query(RELAY_SEEN_SQL, [device.tenantId, key]);
      return {
        document: built.document.toString('base64'), signature: signature.toString('base64'), version: built.version,
        issued_at: built.issuedAt, expires_at: built.expiresAt, poll_after_seconds: RELAY_POLL_SECONDS,
      };
    });
  }

  // ── reconcile and timeout ───────────────────────────────────────────────

  private async reconcileOne(m: EntityManager, tenantId: string, row: any, actor: string): Promise<SessionUpdate> {
    const cmd = row.command_id ? ((await m.query(COMMAND_SQL, [tenantId, row.command_id])) ?? [])[0] ?? null : null;
    const evs = row.command_id ? (await m.query(SESSION_EVENTS_SQL, [tenantId, row.device_id, row.command_id])) ?? [] : [];
    const u = reconcileSession(row, cmd, evs, new Date());
    if (!Object.keys(u).length) return u;
    if (u.sendEnd) {
      try {
        await this.sendEnd(m, tenantId, row, 'assist-timeout');
      } catch (err) {
        this.logger.warn(`END for timed-out session ${row.id} not issued: ${err}`);
      }
    }
    const [after] = returningRows(await m.query(APPLY_UPDATE_SQL, [tenantId, row.id, u.status ?? null, u.consent ?? null, u.consent_at ?? null,
      u.started_at ?? null, u.ended_at ?? null, u.end_reason ?? null, u.frames ?? null, u.bytes ?? null]));
    if (!after) return u;
    const base = { device_id: row.device_id, technician: row.technician, command_id: row.command_id };
    if (u.consent) {
      await this.audit.append(m, { tenantId, actor, action: 'assist.session_consent', targetType: 'assist_session', targetId: row.id,
        payload: { ...base, consent: u.consent, at: u.consent_at } });
    }
    if (u.status === 'active') {
      await this.audit.append(m, { tenantId, actor, action: 'assist.session_started', targetType: 'assist_session', targetId: row.id,
        payload: { ...base, at: u.started_at } });
    }
    if (u.status && !['issued', 'active'].includes(u.status)) {
      const started = after.started_at ? new Date(after.started_at).getTime() : null;
      await this.audit.append(m, { tenantId, actor, action: 'assist.session_ended', targetType: 'assist_session', targetId: row.id,
        payload: { ...base, status: u.status, end_reason: u.end_reason, consent: after.consent,
          duration_seconds: started && u.ended_at ? Math.round((u.ended_at.getTime() - started) / 1000) : 0,
          frames: after.frames ?? 0, bytes: after.bytes ?? 0, relay: after.relay_stats ?? null, server_timeout: u.sendEnd === true || undefined } });
    }
    return u;
  }

  private async reconcileTenant(m: EntityManager, tenantId: string, actor: string) {
    for (const row of (await m.query(OPEN_SESSIONS_SQL, [tenantId])) ?? []) {
      await this.reconcileOne(m, tenantId, row, actor);
    }
  }

  /** Every 15 s: follow every open session (events, results) and end the overdue ones. */
  @Cron('*/15 * * * * *')
  async sweep(): Promise<void> {
    if (!this.dataSource) return;
    const tenants: Tenant[] = await this.dataSource.manager.find(Tenant);
    for (const t of tenants) {
      try {
        await this.dataSource.transaction(async (m) => {
          await bindTenant(m, t.id);
          await this.reconcileTenant(m, t.id, 'assist-timeout');
        });
      } catch (err) {
        this.logger.error(`assist sweep for tenant ${t.id} failed: ${err}`);
      }
    }
  }
}

/**
 * GET the relay's view with the viewer token. TLS 1.3; the relay's
 * registered certificate is the only trust root and must be exactly the
 * certificate presented (pinned by fingerprint; the URL's host name may
 * differ from the names devices use).
 */
export function fetchRelayView(viewerUrl: string, certPem: string, sessionId: string, token: string, after: number): Promise<any> {
  const pinned = new X509Certificate(certPem);
  const u = new URL(viewerUrl);
  return new Promise((resolve, reject) => {
    const req = httpsRequest({
      host: u.hostname, port: Number(u.port || 443), method: 'GET',
      path: `/v1/assist/view?session=${encodeURIComponent(sessionId)}&after=${after}`,
      headers: { Authorization: `Bearer ${token}` }, ca: certPem, minVersion: 'TLSv1.3',
      checkServerIdentity: (_host, cert) => (cert.fingerprint256 === pinned.fingerprint256 ? undefined
        : new Error('the relay presented a certificate other than the registered one')),
      timeout: 10_000, agent: false,
    }, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on('data', (c: Buffer) => {
        size += c.length;
        if (size > 32 * 1024 * 1024) req.destroy(new Error('relay answer too large'));
        else chunks.push(c);
      });
      res.on('end', () => {
        if (res.statusCode !== 200) return reject(new ServiceUnavailableException(`relay answered HTTP ${res.statusCode}`));
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        } catch (err) {
          reject(err);
        }
      });
    });
    req.on('timeout', () => req.destroy(new Error('relay did not answer in time')));
    req.on('error', (err) => reject(new ServiceUnavailableException(`relay unreachable: ${err.message}`)));
    req.end();
  });
}

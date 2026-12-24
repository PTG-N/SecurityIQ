import {
  BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException, ServiceUnavailableException,
} from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { X509Certificate, createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../../common/audit/audit.service';
import { AgentEnrolmentService } from '../agent-enrolment.service';
import { AgentDeviceContext, returningRows, withTenant } from '../agent-tenancy';
import { CommandKeyService, CommandKeyUnavailableError } from '../keys/command-key.service';
import { DEVICE_STATES_SQL, ENABLED_APPS_SQL, ENABLED_RULES_SQL, LIST_APPS_SQL, LIVE_TICKETS_SQL } from './access-sql';
import { AccessInputError, ID_RE, REGISTRATION_TTL_HOURS, RuleRow } from './access-wire';
import {
  ADD_CONNECTOR_APPS_SQL, BROKER_EVENTS_SQL, BROKER_FOR_DEVICE_SQL, BROKER_FOR_REGISTRATION_SQL, BROKER_SEEN_SQL, CLEAR_CONNECTOR_APPS_SQL,
  CONNECTOR_EXISTS_SQL, CONNECTOR_FOR_DEVICE_SQL, CONNECTOR_FOR_REGISTRATION_SQL, CONNECTOR_SEEN_SQL, CREATE_BROKER_SQL, CREATE_CONNECTOR_SQL,
  DEVICE_GROUP_SQL, LIST_BROKERS_SQL, LIST_CONNECTORS_SQL, REGISTER_BROKER_SQL, REGISTER_CONNECTOR_SQL, SET_BROKER_ENABLED_SQL,
  SET_BROKER_WITHDRAW_SQL, SET_CONNECTOR_ENABLED_SQL,
} from './zta-sql';
import {
  BROKER_DEVICE_GROUP, BROKER_SIGNING_DOMAIN, BrokerAppRow, BrokerRow, CONNECTOR_DEVICE_GROUP, CONNECTOR_POLL_SECONDS, CONNECTOR_SIGNING_DOMAIN,
  ConnectorRow, WITHDRAW_MAX, WITHDRAW_MIN, brokerTiming, buildBrokerDocument, buildConnectorDocument, connectorState, liveConnectors,
  newZtaCode, onlineState, parseAppKeys, parseBrokerInput, parseConnectorInput, sanitiseHealth, ztaCodeMatches, ztaSigningBytes,
} from './zta-wire';

function badRequest<T>(fn: () => T): T {
  try {
    return fn();
  } catch (err) {
    if (err instanceof AccessInputError) throw new BadRequestException(err.message);
    throw err;
  }
}

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);

/**
 * Zero-trust access without VPN (decision 17 item 6, docs/agent/ZTA-BROKER.md):
 * brokers and connectors (operator side), and their device-authenticated
 * routes (registration, signed documents, health).
 */
@Injectable()
export class ZtaService {
  constructor(
    private readonly keys: CommandKeyService,
    private readonly audit: AuditService,
    private readonly enrolment: AgentEnrolmentService,
    @InjectDataSource() private readonly dataSource?: DataSource,
  ) {}

  // ── Operator side ───────────────────────────────────────────────────────

  async listBrokers(m: EntityManager, tenantId: string) {
    const rows: any[] = (await m.query(LIST_BROKERS_SQL, [tenantId])) ?? [];
    const now = Date.now();
    return rows.map((b) => ({ ...b, certificate_pem: undefined, state: onlineState(b, now) }));
  }

  async createBroker(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const b = badRequest(() => parseBrokerInput(body));
    const { code, hash } = newZtaCode('broker');
    let row: any;
    try {
      [row] = returningRows(await m.query(CREATE_BROKER_SQL, [tenantId, b.broker_key, b.name, b.address, b.server_name, b.connector_address,
        b.connector_server_name, b.withdraw_within_seconds, hash, REGISTRATION_TTL_HOURS, actor]));
    } catch (err) {
      if (String((err as any)?.code) === '23505') throw new ConflictException(`Broker ${b.broker_key} already exists.`);
      throw err;
    }
    const token = await this.enrolment.createToken(m, tenantId, actor, {
      kind: 'single_use', label: `access broker ${b.broker_key}`, device_group: BROKER_DEVICE_GROUP, expires_in_days: 1,
    });
    await this.audit.append(m, { tenantId, actor, action: 'access.broker_created', targetType: 'access_broker', targetId: b.broker_key,
      payload: { address: b.address, connector_address: b.connector_address, withdraw_within_seconds: b.withdraw_within_seconds } });
    return { ...row, registration_code: code, enrolment_token: token.token, enrolment_token_expires_at: token.expires_at };
  }

  async setBrokerEnabled(m: EntityManager, tenantId: string, actor: string, key: string, enabled: boolean) {
    const rows = returningRows(await m.query(SET_BROKER_ENABLED_SQL, [tenantId, key, enabled]));
    if (!rows.length) throw new NotFoundException(`No broker ${key}.`);
    await this.audit.append(m, { tenantId, actor, action: enabled ? 'access.broker_enabled' : 'access.broker_disabled',
      targetType: 'access_broker', targetId: key });
    return rows[0];
  }

  /** ZTA-02.2: how fast an open stream is withdrawn after the control plane learns of a posture failure. */
  async setBrokerWithdraw(m: EntityManager, tenantId: string, actor: string, key: string, seconds: unknown) {
    const n = Number(seconds);
    if (!Number.isInteger(n) || n < WITHDRAW_MIN || n > WITHDRAW_MAX) {
      throw new BadRequestException(`withdraw_within_seconds must be ${WITHDRAW_MIN}-${WITHDRAW_MAX}`);
    }
    const rows = returningRows(await m.query(SET_BROKER_WITHDRAW_SQL, [tenantId, key, n]));
    if (!rows.length) throw new NotFoundException(`No broker ${key}.`);
    await this.audit.append(m, { tenantId, actor, action: 'access.broker_withdraw_set', targetType: 'access_broker', targetId: key,
      payload: { withdraw_within_seconds: n } });
    return rows[0];
  }

  async listConnectors(m: EntityManager, tenantId: string) {
    const rows: any[] = (await m.query(LIST_CONNECTORS_SQL, [tenantId])) ?? [];
    const now = Date.now();
    return rows.map((c) => ({ ...c, certs: undefined, state: connectorState(c, now) }));
  }

  async createConnector(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const c = badRequest(() => parseConnectorInput(body));
    const { code, hash } = newZtaCode('connector');
    let row: any;
    try {
      [row] = returningRows(await m.query(CREATE_CONNECTOR_SQL, [tenantId, c.connector_key, c.name, hash, REGISTRATION_TTL_HOURS, actor]));
    } catch (err) {
      if (String((err as any)?.code) === '23505') throw new ConflictException(`Connector ${c.connector_key} already exists.`);
      throw err;
    }
    const apps = await this.mapApps(m, tenantId, actor, c.connector_key, c.apps);
    const token = await this.enrolment.createToken(m, tenantId, actor, {
      kind: 'single_use', label: `app connector ${c.connector_key}`, device_group: CONNECTOR_DEVICE_GROUP, expires_in_days: 1,
    });
    await this.audit.append(m, { tenantId, actor, action: 'access.connector_created', targetType: 'access_connector', targetId: c.connector_key,
      payload: { apps } });
    return { ...row, apps, registration_code: code, enrolment_token: token.token, enrolment_token_expires_at: token.expires_at };
  }

  private async mapApps(m: EntityManager, tenantId: string, actor: string, key: string, apps: string[]): Promise<string[]> {
    await m.query(CLEAR_CONNECTOR_APPS_SQL, [tenantId, key]);
    if (!apps.length) return [];
    const added = returningRows(await m.query(ADD_CONNECTOR_APPS_SQL, [tenantId, key, apps, actor])).map((r: any) => r.app_key);
    const missing = apps.filter((a) => !added.includes(a));
    if (missing.length) throw new BadRequestException(`No app ${missing.join(', ')}.`);
    return added.sort();
  }

  async setConnectorApps(m: EntityManager, tenantId: string, actor: string, key: string, body: unknown) {
    if (!ID_RE.test(key)) throw new BadRequestException('bad connector key');
    const apps = badRequest(() => parseAppKeys(isObj(body) ? body.apps : undefined));
    if (!((await m.query(CONNECTOR_EXISTS_SQL, [tenantId, key])) ?? []).length) throw new NotFoundException(`No connector ${key}.`);
    const mapped = await this.mapApps(m, tenantId, actor, key, apps);
    await this.audit.append(m, { tenantId, actor, action: 'access.connector_apps_set', targetType: 'access_connector', targetId: key,
      payload: { apps: mapped } });
    return { connector_key: key, apps: mapped };
  }

  async setConnectorEnabled(m: EntityManager, tenantId: string, actor: string, key: string, enabled: boolean) {
    const rows = returningRows(await m.query(SET_CONNECTOR_ENABLED_SQL, [tenantId, key, enabled]));
    if (!rows.length) throw new NotFoundException(`No connector ${key}.`);
    await this.audit.append(m, { tenantId, actor, action: enabled ? 'access.connector_enabled' : 'access.connector_disabled',
      targetType: 'access_connector', targetId: key });
    return rows[0];
  }

  /** Overview: brokers, connectors, and each app with its route and the connectors serving it. */
  async overview(m: EntityManager, tenantId: string) {
    const [brokers, connectors, apps] = await Promise.all([
      this.listBrokers(m, tenantId), this.listConnectors(m, tenantId), m.query(LIST_APPS_SQL, [tenantId]).then((r: any) => r ?? []),
    ]);
    return {
      brokers, connectors,
      apps: (apps as any[]).map((a) => {
        const serving = connectors.filter((c) => (c.apps ?? []).includes(a.app_key));
        return {
          app_key: a.app_key, name: a.name, hosts: a.hosts, ports: a.ports, route: a.route ?? 'gateway', enabled: a.enabled,
          connectors: serving.map((c) => ({ connector_key: c.connector_key, state: c.state })),
          available: (a.route ?? 'gateway') !== 'broker' ? null : serving.some((c) => c.state === 'online'),
        };
      }),
    };
  }

  async accessLog(m: EntityManager, tenantId: string, limit: number) {
    const n = Math.min(Math.max(Number.isFinite(limit) ? limit : 100, 1), 500);
    const rows: any[] = (await m.query(BROKER_EVENTS_SQL, [tenantId, n])) ?? [];
    return rows.map((e) => {
      const r = isObj(e.raw_event) ? e.raw_event : {};
      return {
        occurred_at: e.occurred_at, decision: r.decision ?? null, reason: r.reason ?? null, decided_by: r.decided_by ?? null,
        user: r.user ?? null, mfa: r.mfa ?? null, laptop: r.client_device_id ?? null, app: r.app_id ?? null, target: r.target ?? null,
        broker: r.broker_id ?? null, connector: r.connector_id ?? null, rule: r.rule_id ?? null, setup_ms: r.setup_ms ?? null,
        revoked_reason: r.revoked_reason ?? null, reported_by: e.device_id, module: e.module,
      };
    });
  }

  // ── Device-authenticated routes ─────────────────────────────────────────

  private db(): DataSource {
    if (!this.dataSource) throw new ServiceUnavailableException('No database.');
    return this.dataSource;
  }

  private async requireGroup(m: EntityManager, device: AgentDeviceContext, group: string): Promise<boolean> {
    const [d] = (await m.query(DEVICE_GROUP_SQL, [device.tenantId, device.deviceId])) ?? [];
    return d?.device_group === group;
  }

  private async sign(m: EntityManager, device: AgentDeviceContext, bytes: Buffer): Promise<Buffer> {
    try {
      const { signer } = await this.keys.signerForDevice(m, device.tenantId, device.deviceId);
      return await signer.sign(bytes);
    } catch (err) {
      if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
      throw err;
    }
  }

  /** POST access-broker/register: bind the enrolled broker device and its TLS certificate with the one-time code. */
  async registerBroker(device: AgentDeviceContext, body: unknown) {
    if (!isObj(body)) throw new BadRequestException('body must be an object');
    const key = body.broker_id;
    if (typeof key !== 'string' || !ID_RE.test(key)) throw new BadRequestException('broker_id is required');
    const pem = typeof body.certificate_pem === 'string' ? body.certificate_pem : '';
    let cert: X509Certificate;
    try {
      cert = new X509Certificate(pem);
    } catch {
      throw new BadRequestException('certificate_pem is not a certificate');
    }
    if (pem.length > 16384 || cert.ca) throw new BadRequestException('certificate_pem must be the broker\'s own (non-CA) certificate');
    const names = Array.isArray(body.names) ? body.names.filter((n: unknown) => typeof n === 'string').slice(0, 32) as string[] : [];
    const version = typeof body.version === 'string' ? body.version.slice(0, 64) : null;
    return withTenant(this.db(), device.tenantId, async (m) => {
      const [b] = (await m.query(BROKER_FOR_REGISTRATION_SQL, [device.tenantId, key])) ?? [];
      const refuse = () => new ForbiddenException('Broker registration refused.');
      if (!b || b.device_id || !b.registration_expires_at || new Date(b.registration_expires_at).getTime() < Date.now()
        || !ztaCodeMatches('broker', body.registration_code, b.registration_code_hash) || !(await this.requireGroup(m, device, BROKER_DEVICE_GROUP))) {
        await this.audit.append(m, { tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: 'access.broker_registration_refused',
          targetType: 'access_broker', targetId: key });
        throw refuse();
      }
      for (const n of [b.server_name, b.connector_server_name]) {
        if (!(isIP(n) ? cert.checkIP(n) : cert.checkHost(n))) throw new BadRequestException(`the certificate does not hold the broker's name ${n}`);
      }
      const sha = createHash('sha256').update(cert.raw).digest('hex');
      const done = returningRows(await m.query(REGISTER_BROKER_SQL, [device.tenantId, key, device.deviceId, cert.toString(), sha, names, version]));
      if (!done.length) throw refuse();
      await this.audit.append(m, { tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: 'access.broker_registered',
        targetType: 'access_broker', targetId: key, payload: { certificate_sha256: sha, names } });
      return { broker_id: key, status: 'registered' };
    });
  }

  /** POST access-broker/session: the signed broker document (ZTA-BROKER.md 4.2). */
  async brokerSession(device: AgentDeviceContext, body: unknown) {
    if (!isObj(body)) throw new BadRequestException('body must be an object');
    const key = body.broker_id;
    if (typeof key !== 'string' || !ID_RE.test(key)) throw new BadRequestException('broker_id is required');
    const held = typeof body.policy_version === 'string' ? body.policy_version : null;
    const stats = isObj(body.stats) ? body.stats : {};
    const version = typeof body.version === 'string' ? body.version.slice(0, 64) : null;
    return withTenant(this.db(), device.tenantId, async (m) => {
      const [b] = (await m.query(BROKER_FOR_DEVICE_SQL, [device.tenantId, key, device.deviceId])) ?? [];
      if (!b) throw new ForbiddenException('This device is not that broker.');
      if (!b.enabled) throw new ForbiddenException('This broker is disabled.');
      const apps: BrokerAppRow[] = (await m.query(ENABLED_APPS_SQL, [device.tenantId])) ?? [];
      const rules: RuleRow[] = (await m.query(ENABLED_RULES_SQL, [device.tenantId])) ?? [];
      const devices = (await m.query(DEVICE_STATES_SQL, [device.tenantId])) ?? [];
      const tickets = (await m.query(LIVE_TICKETS_SQL, [device.tenantId])) ?? [];
      const connectors: ConnectorRow[] = liveConnectors((await m.query(LIST_CONNECTORS_SQL, [device.tenantId])) ?? []);
      const built = badRequest(() => buildBrokerDocument(b, apps, rules, devices, connectors, tickets, new Date(), held));
      const signature = await this.sign(m, device, ztaSigningBytes(BROKER_SIGNING_DOMAIN, key, built.version, built.issuedAt, built.expiresAt, built.document));
      const statsText = JSON.stringify(stats);
      await m.query(BROKER_SEEN_SQL, [device.tenantId, key, built.version, statsText.length <= 4096 ? statsText : '{}', version]);
      return {
        document: built.document.toString('base64'), signature: signature.toString('base64'), version: built.version,
        issued_at: built.issuedAt, expires_at: built.expiresAt, poll_after_seconds: brokerTiming(b.withdraw_within_seconds).pollAfter,
      };
    });
  }

  /** POST access-connector/register: bind the enrolled connector device with the one-time code. */
  async registerConnector(device: AgentDeviceContext, body: unknown) {
    if (!isObj(body)) throw new BadRequestException('body must be an object');
    const key = body.connector_id;
    if (typeof key !== 'string' || !ID_RE.test(key)) throw new BadRequestException('connector_id is required');
    const version = typeof body.version === 'string' ? body.version.slice(0, 64) : null;
    return withTenant(this.db(), device.tenantId, async (m) => {
      const [c] = (await m.query(CONNECTOR_FOR_REGISTRATION_SQL, [device.tenantId, key])) ?? [];
      const refuse = () => new ForbiddenException('Connector registration refused.');
      if (!c || c.device_id || !c.registration_expires_at || new Date(c.registration_expires_at).getTime() < Date.now()
        || !ztaCodeMatches('connector', body.registration_code, c.registration_code_hash)
        || !(await this.requireGroup(m, device, CONNECTOR_DEVICE_GROUP))) {
        await this.audit.append(m, { tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: 'access.connector_registration_refused',
          targetType: 'access_connector', targetId: key });
        throw refuse();
      }
      const done = returningRows(await m.query(REGISTER_CONNECTOR_SQL, [device.tenantId, key, device.deviceId, version]));
      if (!done.length) throw refuse();
      await this.audit.append(m, { tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: 'access.connector_registered',
        targetType: 'access_connector', targetId: key });
      return { connector_id: key, status: 'registered' };
    });
  }

  /** POST access-connector/session: the signed connector configuration; stores its health. */
  async connectorSession(device: AgentDeviceContext, body: unknown) {
    if (!isObj(body)) throw new BadRequestException('body must be an object');
    const key = body.connector_id;
    if (typeof key !== 'string' || !ID_RE.test(key)) throw new BadRequestException('connector_id is required');
    const held = typeof body.config_version === 'string' ? body.config_version : null;
    const health = sanitiseHealth(body.health);
    const version = typeof body.version === 'string' ? body.version.slice(0, 64) : null;
    return withTenant(this.db(), device.tenantId, async (m) => {
      const [c] = (await m.query(CONNECTOR_FOR_DEVICE_SQL, [device.tenantId, key, device.deviceId])) ?? [];
      if (!c) throw new ForbiddenException('This device is not that connector.');
      if (!c.enabled) throw new ForbiddenException('This connector is disabled.');
      const apps: BrokerAppRow[] = (await m.query(ENABLED_APPS_SQL, [device.tenantId])) ?? [];
      const brokers: BrokerRow[] = (await m.query(LIST_BROKERS_SQL, [device.tenantId])) ?? [];
      const built = buildConnectorDocument(key, apps, c.apps ?? [], brokers, new Date(), held);
      const signature = await this.sign(m, device, ztaSigningBytes(CONNECTOR_SIGNING_DOMAIN, key, built.version, built.issuedAt, built.expiresAt, built.document));
      const text = JSON.stringify(health);
      await m.query(CONNECTOR_SEEN_SQL, [device.tenantId, key, built.version, text.length <= 8192 ? text : '{}', version]);
      return {
        document: built.document.toString('base64'), signature: signature.toString('base64'), version: built.version,
        issued_at: built.issuedAt, expires_at: built.expiresAt, poll_after_seconds: CONNECTOR_POLL_SECONDS,
      };
    });
  }
}

import {
  BadRequestException, ConflictException, ForbiddenException, Injectable, Logger, NotFoundException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { X509Certificate, createHash } from 'node:crypto';
import { DataSource, EntityManager } from 'typeorm';
import { AuditService } from '../../../common/audit/audit.service';
import { AgentEnrolmentService } from '../agent-enrolment.service';
import { AgentPolicyService } from '../agent-policy.service';
import { AgentDeviceContext, returningRows, withTenant } from '../agent-tenancy';
import { CommandKeyService, CommandKeyUnavailableError } from '../keys/command-key.service';
import {
  APP_EXISTS_SQL, CREATE_GATEWAY_SQL, DELETE_APP_SQL, DELETE_RULE_SQL, DEVICE_STATES_SQL, ENABLED_APPS_SQL,
  ENABLED_RULES_SQL, GATEWAY_FOR_DEVICE_SQL, GATEWAY_FOR_REGISTRATION_SQL, GATEWAY_SEEN_SQL, LIST_APPS_SQL,
  LIST_GATEWAYS_SQL, LIST_RULES_SQL, LIVE_TICKETS_SQL, RECENT_EVENTS_SQL, REGISTER_GATEWAY_SQL, SET_GATEWAY_ENABLED_SQL,
  UPSERT_APP_SQL, UPSERT_RULE_SQL,
} from './access-sql';
import {
  ACCESS_POLL_SECONDS, AccessInputError, AppRow, GATEWAY_DEVICE_GROUP, GatewayRow, ID_RE, REGISTRATION_TTL_HOURS,
  RuleRow, SectionOptions, accessPolicySigningBytes, agentAccessSection, buildAccessDocument, newRegistrationCode,
  parseAppInput, parseGatewayInput, parseRuleInput, registrationCodeMatches, ruleNeedsV2,
} from './access-wire';
import { LIST_BROKERS_SQL } from './zta-sql';
import { agentBrokerEntries } from './zta-wire';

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
 * Private access (decision 14): the app catalogue, rules and gateways
 * (operator side, tenant-bound manager from the tenancy interceptor), and
 * the two gateway routes (registration, signed policy) in the gateway
 * device's own tenant transaction.
 */
@Injectable()
export class AccessService {
  private readonly logger = new Logger('access');

  constructor(
    private readonly keys: CommandKeyService,
    private readonly audit: AuditService,
    private readonly enrolment: AgentEnrolmentService,
    private readonly policies: AgentPolicyService,
    @InjectDataSource() private readonly dataSource?: DataSource,
  ) {}

  // ── Apps ────────────────────────────────────────────────────────────────

  async listApps(m: EntityManager, tenantId: string) {
    return (await m.query(LIST_APPS_SQL, [tenantId])) ?? [];
  }

  async upsertApp(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const a = badRequest(() => parseAppInput(body));
    const [row] = returningRows(await m.query(UPSERT_APP_SQL, [tenantId, a.app_key, a.name, a.hosts, a.ports, a.gateways, a.enabled, actor, a.route]));
    await this.audit.append(m, { tenantId, actor, action: 'access.app_saved', targetType: 'access_app', targetId: a.app_key, payload: a });
    return row;
  }

  async deleteApp(m: EntityManager, tenantId: string, actor: string, key: string) {
    if (!ID_RE.test(key)) throw new BadRequestException('bad app key');
    const rows = returningRows(await m.query(DELETE_APP_SQL, [tenantId, key]));
    if (!rows.length) throw new NotFoundException(`No app ${key}.`);
    await this.audit.append(m, { tenantId, actor, action: 'access.app_deleted', targetType: 'access_app', targetId: key });
    return { deleted: key };
  }

  // ── Rules ───────────────────────────────────────────────────────────────

  async listRules(m: EntityManager, tenantId: string) {
    return (await m.query(LIST_RULES_SQL, [tenantId])) ?? [];
  }

  async upsertRule(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const r = badRequest(() => parseRuleInput(body));
    if (!((await m.query(APP_EXISTS_SQL, [tenantId, r.app_key])) ?? []).length) throw new BadRequestException(`No app ${r.app_key}.`);
    const [row] = returningRows(await m.query(UPSERT_RULE_SQL, [
      tenantId, r.rule_key, r.app_key, r.priority, r.action, r.device_groups, r.users, JSON.stringify(r.require), r.enabled, actor,
      r.idp_users, r.idp_groups,
    ]));
    await this.audit.append(m, { tenantId, actor, action: 'access.rule_saved', targetType: 'access_rule', targetId: r.rule_key, payload: r });
    return row;
  }

  async deleteRule(m: EntityManager, tenantId: string, actor: string, key: string) {
    if (!ID_RE.test(key)) throw new BadRequestException('bad rule key');
    const rows = returningRows(await m.query(DELETE_RULE_SQL, [tenantId, key]));
    if (!rows.length) throw new NotFoundException(`No rule ${key}.`);
    await this.audit.append(m, { tenantId, actor, action: 'access.rule_deleted', targetType: 'access_rule', targetId: key });
    return { deleted: key };
  }

  // ── Gateways ────────────────────────────────────────────────────────────

  async listGateways(m: EntityManager, tenantId: string) {
    const rows: any[] = (await m.query(LIST_GATEWAYS_SQL, [tenantId])) ?? [];
    const now = Date.now();
    return rows.map((g) => ({
      ...g,
      certificate_pem: undefined,
      state: !g.device_id ? (g.registration_pending ? 'awaiting_registration' : 'registration_expired')
        : !g.enabled ? 'disabled'
          : g.last_seen_at && now - new Date(g.last_seen_at).getTime() < 60_000 ? 'online' : 'offline',
    }));
  }

  /**
   * Create a gateway: returns, once, the registration code and a
   * single-use enrolment token (device group `access-gateways`) for
   * `accessgw register`.
   */
  async createGateway(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const g = badRequest(() => parseGatewayInput(body));
    const { code, hash } = newRegistrationCode();
    let row: any;
    try {
      [row] = returningRows(await m.query(CREATE_GATEWAY_SQL, [tenantId, g.gateway_key, g.name, g.address, g.server_name, hash, REGISTRATION_TTL_HOURS, actor]));
    } catch (err) {
      if (String((err as any)?.code) === '23505') throw new ConflictException(`Gateway ${g.gateway_key} already exists.`);
      throw err;
    }
    const token = await this.enrolment.createToken(m, tenantId, actor, {
      kind: 'single_use', label: `access gateway ${g.gateway_key}`, device_group: GATEWAY_DEVICE_GROUP, expires_in_days: 1,
    });
    await this.audit.append(m, { tenantId, actor, action: 'access.gateway_created', targetType: 'access_gateway', targetId: g.gateway_key,
      payload: { address: g.address, server_name: g.server_name } });
    return { ...row, registration_code: code, enrolment_token: token.token, enrolment_token_expires_at: token.expires_at };
  }

  async setGatewayEnabled(m: EntityManager, tenantId: string, actor: string, key: string, enabled: boolean) {
    const rows = returningRows(await m.query(SET_GATEWAY_ENABLED_SQL, [tenantId, key, enabled]));
    if (!rows.length) throw new NotFoundException(`No gateway ${key}.`);
    await this.audit.append(m, { tenantId, actor, action: enabled ? 'access.gateway_enabled' : 'access.gateway_disabled',
      targetType: 'access_gateway', targetId: key });
    return rows[0];
  }

  // ── Agent policy section ────────────────────────────────────────────────

  async agentSection(m: EntityManager, tenantId: string, opts: SectionOptions = {}) {
    const gateways: GatewayRow[] = (await m.query(LIST_GATEWAYS_SQL, [tenantId])) ?? [];
    const apps: AppRow[] = (await m.query(ENABLED_APPS_SQL, [tenantId])) ?? [];
    // Decision 17 item 6: registered access brokers (kind broker) for apps routed through them.
    const brokers = agentBrokerEntries((await m.query(LIST_BROKERS_SQL, [tenantId])) ?? []);
    return badRequest(() => agentAccessSection(gateways, apps, opts, brokers));
  }

  /**
   * Publish the next policy version for a device group with the `access`
   * section generated from the catalogue; every other section is kept from
   * the group's current policy (or the tenant default it inherits).
   */
  async publishToGroup(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const b = isObj(body) ? body : {};
    const group = typeof b.device_group === 'string' && b.device_group ? b.device_group : null;
    const section = await this.agentSection(m, tenantId, isObj(b.options) ? b.options as SectionOptions : {});
    const current = await this.policies.targetFor(m, tenantId, group);
    const sections: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(current?.sections ?? {})) sections[k] = v;
    sections.access = section;
    if (isObj(b.webfilter)) sections.webfilter = b.webfilter;
    const policy = await this.policies.publish(m, tenantId, actor, sections, group);
    return { version: String(policy.version), device_group: group, sections: Object.keys(policy.sections), access: section };
  }

  // ── Events ──────────────────────────────────────────────────────────────

  async recent(m: EntityManager, tenantId: string, type: 'access_connection' | 'web_block', limit: number, device = '') {
    const n = Math.min(Math.max(Number.isFinite(limit) ? limit : 100, 1), 500);
    return (await m.query(RECENT_EVENTS_SQL, [tenantId, type, n, device])) ?? [];
  }

  // ── Gateway routes (agent-authenticated) ────────────────────────────────

  private db(): DataSource {
    if (!this.dataSource) throw new ServiceUnavailableException('No database.');
    return this.dataSource;
  }

  /**
   * POST access-gateway/register: the enrolled gateway device binds itself
   * to the gateway record with the one-time code and its TLS certificate.
   */
  async register(device: AgentDeviceContext, body: unknown) {
    if (!isObj(body)) throw new BadRequestException('body must be an object');
    const key = body.gateway_id;
    if (typeof key !== 'string' || !ID_RE.test(key)) throw new BadRequestException('gateway_id is required');
    const pem = typeof body.certificate_pem === 'string' ? body.certificate_pem : '';
    let cert: X509Certificate;
    try {
      cert = new X509Certificate(pem);
    } catch {
      throw new BadRequestException('certificate_pem is not a certificate');
    }
    if (pem.length > 16384 || cert.ca) throw new BadRequestException('certificate_pem must be the gateway\'s own (non-CA) certificate');
    const names = Array.isArray(body.names) ? body.names.filter((n: unknown) => typeof n === 'string').slice(0, 32) as string[] : [];
    const version = typeof body.version === 'string' ? body.version.slice(0, 64) : null;
    return withTenant(this.db(), device.tenantId, async (m) => {
      const [g] = (await m.query(GATEWAY_FOR_REGISTRATION_SQL, [device.tenantId, key])) ?? [];
      // One answer for every refusal: the code does not tell an outsider which part was wrong.
      const refuse = () => new ForbiddenException('Gateway registration refused.');
      if (!g || g.device_id || !g.registration_expires_at || new Date(g.registration_expires_at).getTime() < Date.now()
        || !registrationCodeMatches(body.registration_code, g.registration_code_hash)) {
        await this.audit.append(m, { tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: 'access.gateway_registration_refused',
          targetType: 'access_gateway', targetId: key });
        throw refuse();
      }
      if (!cert.checkHost(g.server_name) && !cert.checkIP(g.server_name)) {
        throw new BadRequestException(`the certificate does not hold the gateway's server name ${g.server_name}`);
      }
      const sha = createHash('sha256').update(cert.raw).digest('hex');
      const done = returningRows(await m.query(REGISTER_GATEWAY_SQL, [device.tenantId, key, device.deviceId, cert.toString(), sha, names, version]));
      if (!done.length) throw refuse();
      await this.audit.append(m, { tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: 'access.gateway_registered',
        targetType: 'access_gateway', targetId: key, payload: { certificate_sha256: sha, names } });
      return { gateway_id: key, status: 'registered' };
    });
  }

  /**
   * POST access-gateway/session: the signed access policy document for this
   * gateway (ZTNA-SWG-DESIGN.md 3.2), signed by the key the gateway device
   * accepts (SR-22 rotation rules, as for its policy).
   */
  async session(device: AgentDeviceContext, body: unknown) {
    if (!isObj(body)) throw new BadRequestException('body must be an object');
    const key = body.gateway_id;
    if (typeof key !== 'string' || !ID_RE.test(key)) throw new BadRequestException('gateway_id is required');
    const held = typeof body.policy_version === 'string' ? body.policy_version : null;
    const stats = isObj(body.stats) ? body.stats : {};
    const version = typeof body.version === 'string' ? body.version.slice(0, 64) : null;
    return withTenant(this.db(), device.tenantId, async (m) => {
      const [g] = (await m.query(GATEWAY_FOR_DEVICE_SQL, [device.tenantId, key, device.deviceId])) ?? [];
      if (!g) throw new ForbiddenException('This device is not that gateway.');
      if (!g.enabled) throw new ForbiddenException('This gateway is disabled.');
      // Apps routed through the access broker are not served by gateways (ZTA-BROKER.md).
      const apps: AppRow[] = ((await m.query(ENABLED_APPS_SQL, [device.tenantId])) ?? []).filter((a: AppRow) => a.route !== 'broker');
      const rules: RuleRow[] = (await m.query(ENABLED_RULES_SQL, [device.tenantId])) ?? [];
      const devices = (await m.query(DEVICE_STATES_SQL, [device.tenantId])) ?? [];
      // Lane idp: live access tickets, listed only when a rule needs the IdP user (format v2).
      const tickets = rules.some(ruleNeedsV2) ? ((await m.query(LIVE_TICKETS_SQL, [device.tenantId])) ?? []) : [];
      const built = badRequest(() => buildAccessDocument(key, apps, rules, devices, new Date(), held, tickets));
      let signature: Buffer;
      try {
        const { signer } = await this.keys.signerForDevice(m, device.tenantId, device.deviceId);
        signature = await signer.sign(accessPolicySigningBytes(key, built.version, built.issuedAt, built.expiresAt, built.document));
      } catch (err) {
        if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
        throw err;
      }
      const statsText = JSON.stringify(stats);
      await m.query(GATEWAY_SEEN_SQL, [device.tenantId, key, built.version, statsText.length <= 4096 ? statsText : '{}', version]);
      return {
        document: built.document.toString('base64'), signature: signature.toString('base64'), version: built.version,
        issued_at: built.issuedAt, expires_at: built.expiresAt, poll_after_seconds: ACCESS_POLL_SECONDS,
      };
    });
  }
}

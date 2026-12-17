import { Injectable, Logger } from '@nestjs/common';
import { Brackets } from 'typeorm';
import { Alert, Endpoint, SecurityEvent } from '../../entities';
import { TenantContext } from '../../common/tenancy/tenant-context';

/**
 * Threat hunting (Part 3 §10).
 *
 * Structured filters rather than a query language. §10 says not to build a
 * proprietary DSL unless the architecture demands one, and it does not: every
 * dimension an analyst named — time, asset, severity, source, IOC, CVE,
 * technique, IP, user, process — is a column with an index behind it. A DSL
 * would add a parser, an injection surface and a manual, and buy nothing.
 *
 * Searches run against three domains and return them separately rather than
 * merged into one synthetic result type. An event, an alert and a vulnerability
 * answer different questions, and flattening them loses which is which.
 *
 * Every branch is parameterised. None of the filter values reach SQL as text.
 */

export interface HuntQuery {
  /** Free text across descriptive fields. */
  q?: string;
  from?: string;
  to?: string;
  deviceId?: string;
  hostname?: string;
  severity?: string;
  source?: string;
  eventType?: string;
  user?: string;
  process?: string;
  ip?: string;
  cve?: string;
  technique?: string;
  limit?: number;
  offset?: number;
}

export interface DomainResult<T> {
  total: number;
  rows: T[];
  /** Filters this domain cannot express. Non-empty means the domain was skipped. */
  notApplicable: string[];
}

/** One open or fixed agent CVE finding, in the hunt result shape. */
export interface VulnFindingRow {
  id: string; deviceId: string; hostname: string | null; cve: string | null; vulnId: string; name: string;
  severity: string; cvss: number | null; kev: boolean; state: string; component: string; installedVersion: string | null;
  fixedVersion: string | null; firstSeenAt: string; lastSeenAt: string; source: 'AGENT';
}

export interface HuntResults {
  query: HuntQuery;
  events: DomainResult<SecurityEvent>;
  alerts: DomainResult<Alert>;
  /** Agent CVE findings (`vuln_finding`), not the old scanner table (decision 15). */
  vulnerabilities: DomainResult<VulnFindingRow>;
  assets: DomainResult<Endpoint>;
  /** §31 — LIVE, NO DATA, or N/A when the filter cannot apply here. */
  dataState: Record<string, 'LIVE' | 'NO DATA' | 'N/A'>;
  tookMs: number;
}

/** N/A when the domain could not honour the filter; never conflated with empty. */
function state(r: { total: number; notApplicable: string[] }): 'LIVE' | 'NO DATA' | 'N/A' {
  if (r.notApplicable.length) return 'N/A';
  return r.total ? 'LIVE' : 'NO DATA';
}

@Injectable()
export class HuntingService {
  private readonly logger = new Logger('hunting');

  constructor(private readonly ctx: TenantContext) {}

  /**
   * Which filters each domain can actually express.
   *
   * This exists because of a genuinely misleading result: filtering by MITRE
   * technique returned every vulnerability, since `vulnerability` has no
   * technique column and the clause was simply never added. Unfiltered rows
   * returned under a filter read as matches. A domain that cannot honour a
   * requested filter must return nothing and say why, not everything.
   */
  private static readonly SUPPORTED: Record<string, Set<string>> = {
    events: new Set(['q', 'from', 'to', 'deviceId', 'hostname', 'severity', 'source',
      'eventType', 'user', 'process', 'ip', 'technique', 'limit', 'offset']),
    alerts: new Set(['q', 'from', 'to', 'deviceId', 'severity', 'source', 'user',
      'technique', 'limit', 'offset']),
    vulnerabilities: new Set(['q', 'from', 'to', 'deviceId', 'severity', 'cve',
      'limit', 'offset']),
    assets: new Set(['q', 'deviceId', 'hostname', 'user', 'limit', 'offset']),
  };

  /** Requested filters the named domain has no column for. */
  private inapplicable(domain: string, query: HuntQuery): string[] {
    const supported = HuntingService.SUPPORTED[domain];
    return Object.entries(query)
      .filter(([k, v]) => v !== undefined && v !== null && v !== '' && !supported.has(k))
      .map(([k]) => k);
  }

  async search(query: HuntQuery): Promise<HuntResults> {
    const started = Date.now();
    // Capped hard: §32 forbids shipping whole datasets to the browser.
    const limit = Math.min(Math.max(Number(query.limit) || 25, 1), 200);
    const offset = Math.max(Number(query.offset) || 0, 0);

    const skip = {
      events: this.inapplicable('events', query),
      alerts: this.inapplicable('alerts', query),
      vulnerabilities: this.inapplicable('vulnerabilities', query),
      assets: this.inapplicable('assets', query),
    };
    const empty = <T>(notApplicable: string[]): DomainResult<T> =>
      ({ total: 0, rows: [], notApplicable });

    const [events, alerts, vulnerabilities, assets] = await Promise.all([
      skip.events.length ? empty<SecurityEvent>(skip.events)
        : this.searchEvents(query, limit, offset).then((r) => ({ ...r, notApplicable: [] })),
      skip.alerts.length ? empty<Alert>(skip.alerts)
        : this.searchAlerts(query, limit, offset).then((r) => ({ ...r, notApplicable: [] })),
      skip.vulnerabilities.length ? empty<VulnFindingRow>(skip.vulnerabilities)
        : this.searchVulnerabilities(query, limit, offset).then((r) => ({ ...r, notApplicable: [] })),
      skip.assets.length ? empty<Endpoint>(skip.assets)
        : this.searchAssets(query, limit, offset).then((r) => ({ ...r, notApplicable: [] })),
    ]);

    return {
      query,
      events, alerts, vulnerabilities, assets,
      dataState: {
        events: state(events),
        alerts: state(alerts),
        vulnerabilities: state(vulnerabilities),
        assets: state(assets),
      },
      tookMs: Date.now() - started,
    };
  }

  private async searchEvents(q: HuntQuery, limit: number, offset: number) {
    const qb = this.ctx.manager.createQueryBuilder(SecurityEvent, 'e');

    if (q.from) qb.andWhere('e.occurredAt >= :from', { from: new Date(q.from) });
    if (q.to) qb.andWhere('e.occurredAt <= :to', { to: new Date(q.to) });
    if (q.deviceId) qb.andWhere('e.deviceId = :deviceId', { deviceId: q.deviceId });
    if (q.hostname) qb.andWhere('e.hostname ILIKE :hostname', { hostname: `%${q.hostname}%` });
    if (q.severity) qb.andWhere('e.severity = :severity', { severity: q.severity });
    if (q.source) qb.andWhere('e.source = :source', { source: q.source });
    if (q.eventType) qb.andWhere('e.eventType = :eventType', { eventType: q.eventType });
    if (q.user) qb.andWhere('e.userName ILIKE :user', { user: `%${q.user}%` });
    if (q.process) {
      qb.andWhere(new Brackets((w) => {
        w.where('e.processName ILIKE :process', { process: `%${q.process}%` })
          .orWhere('e.commandLine ILIKE :process', { process: `%${q.process}%` });
      }));
    }
    if (q.ip) {
      // inet columns compare cleanly against a text cast; an invalid address
      // would otherwise raise rather than simply not matching.
      qb.andWhere(new Brackets((w) => {
        w.where('host(e.sourceIp) = :ip', { ip: q.ip })
          .orWhere('host(e.destinationIp) = :ip', { ip: q.ip });
      }));
    }
    if (q.technique) qb.andWhere('e.mitreTechnique = :technique', { technique: q.technique });
    if (q.q) {
      qb.andWhere(new Brackets((w) => {
        w.where('e.ruleDescription ILIKE :text', { text: `%${q.q}%` })
          .orWhere('e.eventType ILIKE :text', { text: `%${q.q}%` })
          .orWhere('e.processName ILIKE :text', { text: `%${q.q}%` });
      }));
    }

    const [rows, total] = await qb
      .orderBy('e.occurredAt', 'DESC').take(limit).skip(offset).getManyAndCount();
    return { total, rows };
  }

  private async searchAlerts(q: HuntQuery, limit: number, offset: number) {
    const qb = this.ctx.manager.createQueryBuilder(Alert, 'a');

    if (q.from) qb.andWhere('a.lastSeenAt >= :from', { from: new Date(q.from) });
    if (q.to) qb.andWhere('a.lastSeenAt <= :to', { to: new Date(q.to) });
    if (q.deviceId) qb.andWhere('a.deviceId = :deviceId', { deviceId: q.deviceId });
    if (q.severity) qb.andWhere('a.severity = :severity', { severity: q.severity });
    if (q.source) qb.andWhere('a.source = :source', { source: q.source });
    if (q.user) qb.andWhere('a.userName ILIKE :user', { user: `%${q.user}%` });
    if (q.technique) qb.andWhere('a.mitreTechnique = :technique', { technique: q.technique });
    if (q.q) {
      qb.andWhere(new Brackets((w) => {
        w.where('a.title ILIKE :text', { text: `%${q.q}%` })
          .orWhere('a.description ILIKE :text', { text: `%${q.q}%` });
      }));
    }

    const [rows, total] = await qb
      .orderBy('a.lastSeenAt', 'DESC').take(limit).skip(offset).getManyAndCount();
    return { total, rows };
  }

  /** Agent CVE findings (decision 15): the old scanner table is no longer fed. */
  private async searchVulnerabilities(q: HuntQuery, limit: number, offset: number): Promise<{ total: number; rows: VulnFindingRow[] }> {
    const where = ['tenant_id = current_setting(\'app.tenant_id\', true)::uuid'];
    const params: unknown[] = [];
    const add = (sql: string, v: unknown) => { params.push(v); where.push(sql.split('?').join(`$${params.length}`)); };
    if (q.deviceId) add('device_id = ?', q.deviceId);
    if (q.severity) add('severity = ?', q.severity);
    if (q.cve) add('(cve_id ILIKE ? OR vuln_id ILIKE ?)', `%${q.cve}%`);
    if (q.from) add('last_seen_at >= ?', new Date(q.from));
    if (q.to) add('last_seen_at <= ?', new Date(q.to));
    if (q.q) add('(vuln_id ILIKE ? OR cve_id ILIKE ? OR component ILIKE ? OR summary ILIKE ?)', `%${q.q}%`);
    const w = where.join(' AND ');
    const rows: any[] = await this.ctx.manager.query(
      `SELECT id, device_id, hostname, cve_id, vuln_id, summary, severity, cvss_score, kev, state, component, installed_version, fixed_version,
              first_seen_at, last_seen_at
         FROM vuln_finding WHERE ${w}
        ORDER BY (state = 'open') DESC, kev DESC, cvss_score DESC NULLS LAST, last_seen_at DESC
        LIMIT ${limit} OFFSET ${offset}`, params);
    const [{ total }] = await this.ctx.manager.query(`SELECT count(*)::int AS total FROM vuln_finding WHERE ${w}`, params);
    return { total, rows: rows.map(vulnRow) };
  }

  private async searchAssets(q: HuntQuery, limit: number, offset: number) {
    const qb = this.ctx.manager.createQueryBuilder(Endpoint, 'p');

    if (q.deviceId) qb.andWhere('p.deviceId = :deviceId', { deviceId: q.deviceId });
    if (q.hostname) qb.andWhere('p.hostname ILIKE :hostname', { hostname: `%${q.hostname}%` });
    if (q.user) qb.andWhere('p.primaryOwner ILIKE :user', { user: `%${q.user}%` });
    if (q.q) {
      qb.andWhere(new Brackets((w) => {
        w.where('p.hostname ILIKE :text', { text: `%${q.q}%` })
          .orWhere('p.deviceId ILIKE :text', { text: `%${q.q}%` })
          .orWhere('p.primaryOwner ILIKE :text', { text: `%${q.q}%` });
      }));
    }

    const [rows, total] = await qb
      .orderBy('p.lastSeenAt', 'DESC', 'NULLS LAST').take(limit).skip(offset).getManyAndCount();
    return { total, rows };
  }

  /**
   * Everything connected to one asset (§10 pivot, §11 investigation).
   *
   * The analyst's actual question is "show me everything about this machine",
   * and answering it in one round trip is what makes a pivot usable.
   */
  async pivotOnAsset(deviceId: string) {
    const manager = this.ctx.manager;
    const [asset, alerts, vulnerabilities, events] = await Promise.all([
      manager.findOne(Endpoint, { where: { deviceId } }),
      manager.find(Alert, { where: { deviceId }, order: { lastSeenAt: 'DESC' }, take: 50 }),
      manager.query(
        `SELECT id, device_id, hostname, cve_id, vuln_id, summary, severity, cvss_score, kev, state, component, installed_version, fixed_version,
                first_seen_at, last_seen_at
           FROM vuln_finding WHERE device_id = $1 AND state = 'open' ORDER BY kev DESC, cvss_score DESC NULLS LAST LIMIT 50`, [deviceId],
      ).then((r: any[]) => r.map(vulnRow)),
      manager.find(SecurityEvent, { where: { deviceId }, order: { occurredAt: 'DESC' }, take: 100 }),
    ]);

    const techniques = [...new Set([
      ...alerts.map((a) => a.mitreTechnique),
      ...events.map((e) => e.mitreTechnique),
    ].filter((t): t is string => !!t))];

    return {
      asset,
      alerts, vulnerabilities, events,
      techniques,
      counts: {
        alerts: alerts.length,
        vulnerabilities: vulnerabilities.length,
        events: events.length,
        openAlerts: alerts.filter((a) => a.status !== 'resolved' && a.status !== 'closed').length,
      },
      dataState: (alerts.length || vulnerabilities.length || events.length) ? 'LIVE' : 'NO DATA',
    };
  }

  /** Distinct filter values, so the UI offers only what actually exists. */
  async facets() {
    const manager = this.ctx.manager;
    const [eventSources, eventTypes, techniques] = await Promise.all([
      manager.createQueryBuilder(SecurityEvent, 'e')
        .select('DISTINCT e.source', 'v').getRawMany(),
      manager.createQueryBuilder(SecurityEvent, 'e')
        .select('DISTINCT e.eventType', 'v').getRawMany(),
      manager.createQueryBuilder(Alert, 'a')
        .select('DISTINCT a.mitreTechnique', 'v')
        .where('a.mitreTechnique IS NOT NULL').getRawMany(),
    ]);

    return {
      sources: eventSources.map((r) => r.v).filter(Boolean),
      eventTypes: eventTypes.map((r) => r.v).filter(Boolean),
      techniques: techniques.map((r) => r.v).filter(Boolean),
      severities: ['critical', 'high', 'medium', 'low', 'info'],
    };
  }
}

function vulnRow(r: any): VulnFindingRow {
  return {
    id: r.id, deviceId: r.device_id, hostname: r.hostname ?? null, cve: r.cve_id ?? null, vulnId: r.vuln_id, name: r.summary ?? r.vuln_id,
    severity: r.severity, cvss: r.cvss_score === null || r.cvss_score === undefined ? null : Number(r.cvss_score), kev: !!r.kev, state: r.state,
    component: r.component, installedVersion: r.installed_version ?? null, fixedVersion: r.fixed_version ?? null,
    firstSeenAt: r.first_seen_at, lastSeenAt: r.last_seen_at, source: 'AGENT',
  };
}

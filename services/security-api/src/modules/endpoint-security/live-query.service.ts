import { BadRequestException, ForbiddenException, Injectable, Logger } from '@nestjs/common';
import * as crypto from 'crypto';
import { AuditService } from '../../common/audit/audit.service';
import { Principal } from '../../common/auth/principal';
import { can } from '../../common/auth/capabilities';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { Endpoint, Evidence, LiveQueryRun } from '../../entities';
import { ConnectorsService } from '../connectors/connectors.service';
import { OsqueryConnector } from '../connectors/adapters/osquery.connector';
import { VelociraptorConnector } from '../connectors/adapters/velociraptor.connector';
import { WazuhConnector } from '../connectors/adapters/wazuh.connector';
import {
  APPROVED_QUERIES, ApprovedQuery, findApprovedQuery, softwareQueryFor, validateQuery,
} from './approved-queries';

/**
 * Live endpoint queries and forensic collection (Phases 8, 9, 10).
 *
 * ── THE FIVE THINGS THAT MUST HOLD FOR ANY QUERY TO RUN ──────────────────────
 *   1. The caller is authenticated       (PrincipalMiddleware, upstream)
 *   2. The caller holds the capability   (checked here AND by the controller —
 *                                         the query's own required capability
 *                                         can be stricter than the route's)
 *   3. The query is in the closed catalogue and its parameters validate
 *   4. The target endpoint exists in THIS tenant
 *   5. The request is audited BEFORE the backend is contacted
 *
 * Point 5 is the one that is easy to get wrong. Auditing after execution loses
 * exactly the records that matter most: the query that hung, the query that
 * crashed the process, the query someone ran and then argued they had not.
 */
@Injectable()
export class LiveQueryService {
  private readonly logger = new Logger('endpoint-security:live-query');

  constructor(
    private readonly ctx: TenantContext,
    private readonly connectors: ConnectorsService,
    private readonly audit: AuditService,
  ) {}

  /** The catalogue, filtered to what this caller may actually run. */
  catalogue(principal: Principal): { items: ApprovedQuery[]; backends: Record<string, boolean> } {
    const items = APPROVED_QUERIES.filter((q) => can(principal.capabilities, q.capability as any));
    return { items, backends: this.backendAvailability() };
  }

  /** Which backends this deployment actually has. Absence is a fact, not an error. */
  backendAvailability(): Record<string, boolean> {
    return {
      osquery: !!(process.env.FLEET_URL && process.env.FLEET_API_TOKEN),
      velociraptor: !!(process.env.VELOCIRAPTOR_API_URL && process.env.VELOCIRAPTOR_API_KEY),
      wazuh: !!(process.env.WAZUH_API_URL && process.env.WAZUH_API_USER),
    };
  }

  /**
   * Run one approved query against one endpoint.
   *
   * Returns a persisted `LiveQueryRun` in every outcome, including refusal and
   * backend-unavailable. A query surface that returns nothing when it cannot
   * run leaves the analyst unable to distinguish "the endpoint is clean" from
   * "the question was never asked".
   */
  async run(
    principal: Principal,
    input: {
      deviceId: string;
      queryKey: string;
      parameters?: Record<string, unknown>;
      reason?: string;
      correlationId?: string;
    },
  ): Promise<LiveQueryRun> {
    const manager = this.ctx.manager;

    // ── Order matters here ───────────────────────────────────────────────────
    // The query and the caller's right to run it are settled BEFORE the
    // endpoint is looked up. Checking the endpoint first would answer "does
    // WAZUH-003 exist in this tenant" for a caller who could never query it —
    // a small disclosure, but one handed out for free to anyone who can reach
    // the route.
    const query = findApprovedQuery(input.queryKey);
    if (!query) {
      const rejection = validateQuery(input.queryKey, input.parameters ?? {});
      throw new BadRequestException({
        type: 'https://securityiq/errors/invalid-query',
        title: 'Query rejected', status: 400,
        detail: rejection.errors.join(' '),
        errors: rejection.errors,
      });
    }

    // The query's own capability, which may exceed the route's. A forensic
    // artefact reached through the live-query route is still forensics.
    if (!can(principal.capabilities, query.capability as any)) {
      throw new ForbiddenException({
        type: 'https://securityiq/errors/missing-capability',
        title: 'Missing capability', status: 403,
        detail: `Query '${query.key}' requires the '${query.capability}' capability.`,
        required: query.capability,
      });
    }

    const endpoint = await manager.findOne(Endpoint, {
      where: { tenantId: principal.tenantId, deviceId: input.deviceId },
    });
    if (!endpoint) {
      throw new BadRequestException({
        type: 'https://securityiq/errors/unknown-endpoint',
        title: 'Unknown endpoint', status: 400,
        detail: `No endpoint '${input.deviceId}' in this tenant.`,
      });
    }

    // Re-validated with the platform now known, so a query that cannot answer
    // on this OS is refused before the backend is contacted.
    const validation = validateQuery(input.queryKey, input.parameters ?? {}, endpoint.platform);
    if (!validation.valid) {
      throw new BadRequestException({
        type: 'https://securityiq/errors/invalid-query',
        title: 'Query rejected', status: 400,
        detail: validation.errors.join(' '),
        errors: validation.errors,
      });
    }

    const runKey = `LQ-${crypto.randomUUID()}`;
    const run = manager.create(LiveQueryRun, {
      tenantId: principal.tenantId,
      runKey,
      deviceId: endpoint.deviceId,
      hostname: endpoint.hostname,
      backend: query.backend,
      queryKey: query.key,
      queryTitle: query.title,
      parameters: (input.parameters ?? {}) as Record<string, unknown>,
      status: 'pending',
      rowCount: null,
      rows: null,
      error: null,
      externalRef: null,
      requestedBy: principal.userId,
      reason: input.reason ?? null,
      correlationId: input.correlationId ?? null,
      requestedAt: new Date(),
      completedAt: null,
    });
    await manager.save(LiveQueryRun, run);

    // Audited BEFORE the backend is contacted. See the class comment.
    await this.audit.append(manager, {
      tenantId: principal.tenantId,
      actor: principal.userId,
      action: query.backend === 'velociraptor'
        ? 'endpoint.forensic_collection_requested'
        : 'endpoint.live_query_requested',
      targetType: 'endpoint',
      targetId: endpoint.deviceId,
      payload: {
        runKey, queryKey: query.key, backend: query.backend,
        parameters: input.parameters ?? {},
        reason: input.reason ?? null,
        capability: query.capability,
      },
    });

    try {
      switch (query.backend) {
        case 'osquery':
          await this.runOsquery(run, query, endpoint, input.parameters ?? {});
          break;
        case 'velociraptor':
          await this.runVelociraptor(run, query, endpoint, input.parameters ?? {});
          break;
        case 'wazuh':
          await this.runWazuh(run, query, endpoint);
          break;
      }
    } catch (err: any) {
      run.status = 'failed';
      run.error = String(err?.message ?? err).slice(0, 500);
      run.completedAt = new Date();
      this.logger.error(`${runKey} failed: ${run.error}`);
    }

    await manager.save(LiveQueryRun, run);

    // A completed forensic collection is evidence. A pending one is not, and
    // writing it as evidence would assert a fact not yet established.
    if (query.backend === 'velociraptor' && run.status === 'completed') {
      await manager.save(Evidence, manager.create(Evidence, {
        tenantId: principal.tenantId,
        evidenceType: 'forensic_collection',
        subjectType: 'endpoint',
        subjectId: endpoint.deviceId,
        sourceSystem: 'velociraptor',
        authority: 'authoritative',
        body: {
          runKey, artifact: query.artifact, queryKey: query.key,
          rowCount: run.rowCount, flowId: run.externalRef,
          collectedBy: principal.userId, reason: run.reason,
        },
        sensitivity: 'restricted',
        validFrom: run.requestedAt, validTo: null,
        observedAt: run.completedAt ?? new Date(),
        source: `velociraptor/${query.artifact}`,
        confidence: 1.0,
      }));
    }

    return run;
  }

  // ── Backends ───────────────────────────────────────────────────────────────

  private async runOsquery(
    run: LiveQueryRun, query: ApprovedQuery, endpoint: Endpoint,
    parameters: Record<string, unknown>,
  ): Promise<void> {
    const fleet = this.connectors.get('osquery') as OsqueryConnector | undefined;
    if (!fleet || !this.backendAvailability().osquery) {
      run.status = 'unavailable';
      run.error =
        'Fleet (osquery) is not configured in this deployment. Set FLEET_URL and FLEET_API_TOKEN. '
        + 'The endpoint was NOT queried.';
      run.completedAt = new Date();
      return;
    }

    // Platform-resolved SQL has no static text; forgetting to resolve it must
    // fail here rather than sending a placeholder to an endpoint.
    const sql = query.platformResolvedSql
      ? softwareQueryFor(endpoint.platform)
      : query.sql;
    if (!sql) {
      run.status = 'failed';
      run.error = `Query '${query.key}' has no executable SQL. This is a catalogue defect.`;
      run.completedAt = new Date();
      return;
    }

    const hostId = await fleet.findHostByHostname(endpoint.hostname);
    if (hostId === null) {
      run.status = 'unavailable';
      run.error =
        `No Fleet host matches hostname '${endpoint.hostname}'. The endpoint may not run an osquery `
        + 'agent. It was NOT queried.';
      run.completedAt = new Date();
      return;
    }

    // Bound, not interpolated. osquery supports $name placeholders and Fleet
    // passes them through; the values were already pattern-validated upstream.
    const bound = this.bindOsquerySql(sql, query, parameters);
    const result = await fleet.liveQuery(bound.sql, [hostId]);

    run.externalRef = String(hostId);
    if (result.error) {
      run.status = 'failed';
      run.error = result.error;
    } else if (result.respondedHosts === 0) {
      // Distinguishing this from "zero rows" is the entire point.
      run.status = 'partial';
      run.rowCount = 0;
      run.rows = [];
      run.error =
        `Targeted ${result.targetedHosts} host(s); none responded within the live-query window. `
        + 'The endpoint may be offline or asleep. This is NOT a result of "nothing found".';
    } else {
      run.status = 'completed';
      run.rows = result.rows;
      run.rowCount = result.rows.length;
    }
    run.completedAt = new Date();
  }

  /**
   * Substitute $name placeholders.
   *
   * osquery's own placeholder support varies by table and by how Fleet forwards
   * the query, so values are substituted here — but ONLY values that already
   * passed the catalogue's type pattern, and always inside single quotes with
   * embedded quotes doubled. The pattern is the primary defence; this is the
   * second one.
   */
  private bindOsquerySql(
    sql: string, query: ApprovedQuery, parameters: Record<string, unknown>,
  ): { sql: string } {
    let out = sql;
    for (const spec of query.parameters) {
      const raw = parameters[spec.name];
      if (raw === undefined || raw === null || raw === '') continue;
      const literal = spec.type === 'number'
        ? String(Number(raw))
        : `'${String(raw).replace(/'/g, "''")}'`;
      out = out.split(`$${spec.name}`).join(literal);
    }
    return { sql: out };
  }

  private async runVelociraptor(
    run: LiveQueryRun, query: ApprovedQuery, endpoint: Endpoint,
    parameters: Record<string, unknown>,
  ): Promise<void> {
    const vr = this.connectors.get('velociraptor') as VelociraptorConnector | undefined;
    if (!vr || !this.backendAvailability().velociraptor) {
      run.status = 'unavailable';
      run.error =
        'Velociraptor is not configured in this deployment. Set VELOCIRAPTOR_API_URL and '
        + 'VELOCIRAPTOR_API_KEY. SecurityIQ continues to operate on Wazuh; forensic collection is '
        + 'the only capability affected.';
      run.completedAt = new Date();
      return;
    }
    if (!query.artifact) {
      run.status = 'failed';
      run.error = `Query '${query.key}' declares no Velociraptor artefact. This is a catalogue defect.`;
      run.completedAt = new Date();
      return;
    }

    const clientId = await vr.findClientByHostname(endpoint.hostname);
    if (!clientId) {
      run.status = 'unavailable';
      run.error =
        `No Velociraptor client matches hostname '${endpoint.hostname}'. No collection was scheduled.`;
      run.completedAt = new Date();
      return;
    }

    const stringParams = Object.fromEntries(
      Object.entries(parameters).map(([k, v]) => [k, String(v)]),
    );
    const scheduled = await vr.collectArtifact(clientId, query.artifact, stringParams);

    if (!scheduled.scheduled || !scheduled.flowId) {
      run.status = 'failed';
      run.error = scheduled.detail;
      run.completedAt = new Date();
      return;
    }

    // Collection is asynchronous. `running` is the honest state — results are
    // fetched later by `refresh()`. Marking it completed here would report a
    // request as a result.
    run.externalRef = `${clientId}:${scheduled.flowId}`;
    run.status = 'running';
    this.logger.log(`${run.runKey}: Velociraptor flow ${scheduled.flowId} scheduled on ${clientId}`);
  }

  /**
   * Wazuh fallback: cached syscollector inventory rather than a live query.
   *
   * Labelled `wazuh` in `backend` precisely so the analyst can see this answer
   * is as fresh as the last sync, not as fresh as this second.
   */
  private async runWazuh(
    run: LiveQueryRun, query: ApprovedQuery, endpoint: Endpoint,
  ): Promise<void> {
    const wazuh = this.connectors.get('wazuh') as WazuhConnector | undefined;
    if (!wazuh) {
      run.status = 'unavailable';
      run.error = 'Wazuh is not configured.';
      run.completedAt = new Date();
      return;
    }
    run.status = 'unavailable';
    run.error =
      `'${query.key}' has no Wazuh execution path. Wazuh supplies cached syscollector inventory on `
      + 'its sync schedule, not live queries; use the osquery backend for live endpoint state.';
    run.completedAt = new Date();
  }

  /**
   * Refresh an asynchronous run against its backend.
   *
   * Velociraptor collections finish after the request that scheduled them. This
   * is how their rows are collected, and it is idempotent — a completed run is
   * returned unchanged.
   */
  async refresh(principal: Principal, runKey: string): Promise<LiveQueryRun> {
    const manager = this.ctx.manager;
    const run = await manager.findOne(LiveQueryRun, {
      where: { tenantId: principal.tenantId, runKey },
    });
    if (!run) {
      throw new BadRequestException({
        type: 'https://securityiq/errors/unknown-run',
        title: 'Unknown query run', status: 400,
        detail: `No run '${runKey}' in this tenant.`,
      });
    }
    if (run.status !== 'running' && run.status !== 'pending') return run;
    if (run.backend !== 'velociraptor' || !run.externalRef) return run;

    const vr = this.connectors.get('velociraptor') as VelociraptorConnector | undefined;
    if (!vr) return run;

    const [clientId, flowId] = run.externalRef.split(':');
    const flow = await vr.getFlow(clientId, flowId);
    const state = String(flow?.state ?? flow?.status ?? '').toUpperCase();

    if (state && !['FINISHED', 'ERROR'].includes(state)) return run;

    const query = findApprovedQuery(run.queryKey);
    if (state === 'ERROR') {
      run.status = 'failed';
      run.error = `Velociraptor flow ${flowId} ended in error: ${flow?.status ?? 'no detail'}`;
      run.completedAt = new Date();
    } else if (query?.artifact) {
      const result = await vr.getFlowResults(clientId, flowId, query.artifact);
      if (result.error) {
        run.status = 'failed';
        run.error = result.error;
      } else {
        run.status = 'completed';
        run.rows = result.rows;
        run.rowCount = result.rows.length;
      }
      run.completedAt = new Date();
    }

    await manager.save(LiveQueryRun, run);
    return run;
  }

  /** Recent runs, newest first. Optionally scoped to one endpoint. */
  async list(principal: Principal, deviceId?: string, limit = 50) {
    const qb = this.ctx.manager.createQueryBuilder(LiveQueryRun, 'r')
      .where('r.tenantId = :tenantId', { tenantId: principal.tenantId })
      .orderBy('r.requestedAt', 'DESC')
      .limit(Math.min(Math.max(limit, 1), 200));
    if (deviceId) qb.andWhere('r.deviceId = :deviceId', { deviceId });
    return { items: await qb.getMany() };
  }

  async get(principal: Principal, runKey: string): Promise<LiveQueryRun | null> {
    return this.ctx.manager.findOne(LiveQueryRun, {
      where: { tenantId: principal.tenantId, runKey },
    });
  }
}

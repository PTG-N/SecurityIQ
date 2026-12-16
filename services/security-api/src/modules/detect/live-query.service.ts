import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { AgentCommandService } from '../agent-control/agent-command.service';
import { intParam, mustDevice, newKey, parseJson, reasonParam } from './detect-common';
import { LIVE_QUERY_CATALOGUE, applyFilters, findQuery, parseFilters } from './live-query';

function runStatus(cmd: any): string {
  switch (cmd?.status) {
    case 'queued': return 'pending';
    case 'delivered': case 'accepted': return 'running';
    case 'succeeded': return 'completed';
    case 'cancelled': return 'cancelled';
    case 'expired': return 'expired';
    case undefined: case null: return 'unknown';
    default: return 'failed';
  }
}

/**
 * Live query (decision 15): an approved catalogue query run on one endpoint
 * as a signed RUN_APPROVED_QUERY command, results read from the agent's
 * command result and filtered on the server by typed filters. No query
 * language, no SQL, no free text sent to the device.
 */
@Injectable()
export class LiveQueryService {
  constructor(
    private readonly commands: AgentCommandService,
    private readonly audit: AuditService,
  ) {}

  catalogue() {
    return {
      items: LIVE_QUERY_CATALOGUE,
      note: 'Closed catalogue of the agent collect module\'s approved queries. Filters are typed and applied on the server to the rows the '
        + 'agent returns; nothing but the query id is sent to the device. There is no query language.',
    };
  }

  async run(m: EntityManager, tenantId: string, actor: string, body: any) {
    const q = findQuery(String(body?.queryId ?? ''));
    if (!q) throw new BadRequestException(`queryId must be one of: ${LIVE_QUERY_CATALOGUE.map((x) => x.id).join(', ')}.`);
    for (const k of ['sql', 'query', 'vql', 'statement']) {
      if (body?.[k] !== undefined) throw new BadRequestException('Live query takes a catalogue queryId and typed filters only; no query text is accepted.');
    }
    const { filters, errors } = parseFilters(q, body?.filters);
    if (errors.length) throw new BadRequestException(errors.join('; '));
    const reason = reasonParam(body?.reason);
    const d = await mustDevice(m, tenantId, String(body?.deviceId ?? ''));
    if (d.platform && !q.platforms.includes(d.platform)) throw new BadRequestException(`${q.id} is not available on ${d.platform}.`);
    const c = await this.commands.issueOperatorCommand(m, { tenantId, deviceId: d.device_id, type: 'RUN_APPROVED_QUERY', params: { queryId: q.id }, actor });
    const runKey = newKey('LQ');
    await m.query(
      `INSERT INTO detect_live_query_run (tenant_id, run_key, device_id, query_id, filters, command_id, requested_by, reason)
       VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8)`, [tenantId, runKey, d.device_id, q.id, JSON.stringify(filters), c.id, actor, reason]);
    await this.audit.append(m, { tenantId, actor, action: 'detect.live_query', targetType: 'detect_live_query_run', targetId: runKey,
      payload: { deviceId: d.device_id, queryId: q.id, filters, reason, commandId: c.id } });
    return this.get(m, tenantId, runKey);
  }

  async list(m: EntityManager, tenantId: string, q: { deviceId?: string; limit?: string }) {
    const params: unknown[] = [tenantId, intParam(q.limit, 50, 1, 200)];
    let where = '';
    if (q.deviceId) { params.push(q.deviceId); where = `AND r.device_id = $${params.length}`; }
    const rows = await m.query(
      `SELECT r.*, c.status AS command_status, c.finished_at, c.result ->> 'detail' AS detail
         FROM detect_live_query_run r LEFT JOIN agent_command c ON c.tenant_id = r.tenant_id AND c.id = r.command_id
        WHERE r.tenant_id = $1 ${where} ORDER BY r.created_at DESC LIMIT $2`, params);
    return {
      items: (rows ?? []).map((r: any) => ({ runKey: r.run_key, deviceId: r.device_id, queryId: r.query_id, filters: parseJson(r.filters),
        status: runStatus({ status: r.command_status }), requestedBy: r.requested_by, reason: r.reason, requestedAt: r.created_at,
        completedAt: r.finished_at, detail: r.detail })),
    };
  }

  async get(m: EntityManager, tenantId: string, runKey: string) {
    const [r] = (await m.query(`SELECT * FROM detect_live_query_run WHERE tenant_id = $1 AND run_key = $2`, [tenantId, runKey])) ?? [];
    if (!r) throw new NotFoundException(`No live query run ${runKey}.`);
    const [c] = (await m.query(`SELECT status, result, delivered_at, finished_at FROM agent_command WHERE tenant_id = $1 AND id = $2`,
      [tenantId, r.command_id])) ?? [];
    const q = findQuery(r.query_id)!;
    const result = parseJson<any>(c?.result) ?? {};
    const output = result.output ?? null;
    const rows: unknown[] | null = Array.isArray(output?.rows) ? output.rows : null;
    const filters = parseJson<Record<string, any>>(r.filters) ?? {};
    const filtered = rows ? applyFilters(q, rows, filters) : null;
    return {
      runKey: r.run_key, deviceId: r.device_id, queryId: r.query_id, title: q?.title ?? r.query_id, filters,
      requestedBy: r.requested_by, reason: r.reason, requestedAt: r.created_at, commandId: r.command_id,
      status: runStatus(c), deliveredAt: c?.delivered_at ?? null, completedAt: c?.finished_at ?? null, detail: result.detail ?? null,
      rowCount: rows ? rows.length : null,
      matchedRows: filtered ? filtered.length : null,
      rows: filtered ? filtered.slice(0, 5000) : null,
      truncated: output?.truncated === true,
      note: output?.truncated === true
        ? 'The agent\'s result was larger than the 64 KiB command-result limit and was not stored; collect the matching artefact bundle instead.'
        : rows === null && runStatus(c) === 'completed' ? 'The agent reported no rows.' : null,
    };
  }
}

import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { READ_ONLY_JOBS } from '../detect/detect.controller';
import { iso, jsonOf, returned } from './itops-sql';
import { AGENT_JOB_CATALOGUE, jobState } from './jobs';

const JOB_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Read-only agent jobs (decision 15). A job is one signed agent command of a
 * read-only type, queued by the detect lane's
 * `POST /api/v1/endpoints/:deviceId/agent-jobs` and listed by its GET (one
 * job store: agent_command). This service adds the typed catalogue, one job's
 * result, and cancel while the command has not been delivered.
 */
@Injectable()
export class AgentJobsService {
  constructor(private readonly audit: AuditService) {}

  catalogue() {
    return {
      items: AGENT_JOB_CATALOGUE.map((j) => ({ ...j, command: 'RUN_APPROVED_QUERY', approval: 'none (read-only)',
        request: { type: 'RUN_APPROVED_QUERY', params: { queryId: j.id } } })),
      queue: 'POST /api/v1/endpoints/:deviceId/agent-jobs with an item\'s request; GET the same path lists the device\'s jobs',
      readOnlyTypes: READ_ONLY_JOBS,
      note: 'Typed, read-only jobs. No SQL, script or path: a query is a catalogue id. Forensic artefact collection takes data off the device and goes through the two-person response flow instead.',
    };
  }

  private async row(m: EntityManager, t: string, jobId: string) {
    if (!JOB_ID_RE.test(jobId)) throw new BadRequestException('jobKey must be a job id (as returned when the job was queued).');
    const [r] = (await m.query(`SELECT id, device_id, type, params, status, result, issued_by, issued_at, delivered_at, finished_at
      FROM agent_command WHERE tenant_id = $1 AND id = $2`, [t, jobId])) ?? [];
    if (!r || !READ_ONLY_JOBS.includes(r.type)) throw new NotFoundException(`No read-only agent job '${jobId}'.`);
    return r;
  }

  async get(m: EntityManager, t: string, jobId: string) {
    const r = await this.row(m, t, jobId);
    const result = jsonOf<any>(r.result) ?? {};
    const out = result.output ?? {};
    return {
      jobKey: r.id, jobId: r.id, deviceId: r.device_id, type: r.type, params: jsonOf(r.params) ?? {}, state: jobState('issued', r.status),
      commandStatus: r.status, issuedBy: r.issued_by, issuedAt: iso(r.issued_at), deliveredAt: iso(r.delivered_at), finishedAt: iso(r.finished_at),
      detail: result.detail ?? null, rows: Array.isArray(out.rows) ? out.rows : [],
      rowCount: typeof out.row_count === 'number' ? out.row_count : null, truncated: out.truncated ?? null,
      error: out.error ?? null, durationMs: out.duration_ms ?? null, output: Array.isArray(out.rows) ? undefined : out,
    };
  }

  /** Cancel while the command is still queued (not delivered): closed atomically, never sent. */
  async cancel(m: EntityManager, t: string, actor: string, jobId: string) {
    const r = await this.row(m, t, jobId);
    if (r.status !== 'queued') throw new BadRequestException(`Job ${jobId} is ${jobState('issued', r.status)}; only a job whose command has not been delivered can be cancelled.`);
    const done = returned(await m.query(`UPDATE agent_command SET status = 'cancelled', finished_at = now(), updated_at = now(),
        result = jsonb_build_object('status', 'cancelled', 'detail', 'cancelled by operator before delivery', 'cancelled_by', $3::text)
      WHERE tenant_id = $1 AND id = $2 AND status = 'queued' RETURNING id`, [t, jobId, actor]));
    if (!done.length) throw new BadRequestException(`Job ${jobId} was delivered to the agent before it could be cancelled.`);
    await this.audit.append(m, { tenantId: t, actor, action: 'itops.agent_job_cancelled', targetType: 'agent_command', targetId: jobId,
      payload: { deviceId: r.device_id, type: r.type } });
    return this.get(m, t, jobId);
  }
}

import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { AgentCommandService } from '../agent-control/agent-command.service';
import { clampLimit, fleet, iso, jsonOf, returned } from './itops-sql';
import { AGENT_JOB_CATALOGUE, jobSpec, jobState } from './jobs';

const DEVICE_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const JOB_KEY_RE = /^JOB-[0-9A-Z]{6,24}$/;

/**
 * Read-only agent jobs (decision 15): typed jobs from a fixed catalogue,
 * each one RUN_APPROVED_QUERY with a catalogue query id, signed and bound to
 * one device by the agent-control command service. No SQL, no script, no
 * parameter beyond the id. A job can be cancelled only while its command
 * has not been delivered.
 */
@Injectable()
export class AgentJobsService {
  constructor(private readonly audit: AuditService, private readonly commands: AgentCommandService) {}

  catalogue() {
    return { items: AGENT_JOB_CATALOGUE.map((j) => ({ ...j, command: 'RUN_APPROVED_QUERY', approval: 'none (read-only)' })),
      note: 'Typed, read-only jobs run by the collect module. Forensic artefact collection takes data off the device and goes through the two-person response flow instead.' };
  }

  private view(r: any) {
    const result = jsonOf<any>(r.result) ?? null;
    const output = result?.output ?? null;
    return {
      jobKey: r.job_key, deviceId: r.device_id, jobId: r.job_id, state: jobState(r.state, r.command_status), commandId: r.command_id,
      commandStatus: r.command_status ?? null, requestedBy: r.requested_by, requestedAt: iso(r.requested_at),
      cancelledBy: r.cancelled_by ?? null, cancelledAt: iso(r.cancelled_at), finishedAt: iso(r.finished_at),
      detail: result?.detail ?? null,
      rowCount: output && typeof output.row_count === 'number' ? output.row_count : null,
      truncated: output ? !!output.truncated : null,
    };
  }

  private static readonly SELECT = `SELECT j.*, c.status AS command_status, c.result, c.finished_at
    FROM itops_agent_job j LEFT JOIN agent_command c ON c.tenant_id = j.tenant_id AND c.id = j.command_id`;

  async queue(m: EntityManager, t: string, actor: string, deviceId: string, body: Record<string, unknown>) {
    if (!DEVICE_RE.test(deviceId)) throw new BadRequestException('deviceId is not valid.');
    const jobId = String(body.job_id ?? body.jobId ?? '');
    const spec = jobSpec(jobId);
    if (!spec) throw new BadRequestException(`Unknown job '${jobId.slice(0, 64)}'. Jobs: ${AGENT_JOB_CATALOGUE.map((j) => j.id).join(', ')}.`);
    const [f] = await fleet(m, t, deviceId);
    if (!f || !f.has_agent) throw new NotFoundException(`No enrolled SecurityIQ agent for '${deviceId}'.`);
    if (!spec.platforms.includes(f.platform)) throw new BadRequestException(`Job '${jobId}' is not available on ${f.platform}.`);
    const command = await this.commands.issueOperatorCommand(m, { tenantId: t, deviceId, type: 'RUN_APPROVED_QUERY', params: { queryId: jobId }, actor });
    const jobKey = `JOB-${Date.now().toString(36).toUpperCase()}${Math.floor(Math.random() * 1296).toString(36).toUpperCase().padStart(2, '0')}`;
    await m.query(`INSERT INTO itops_agent_job (tenant_id, job_key, device_id, job_id, command_id, requested_by) VALUES ($1, $2, $3, $4, $5, $6)`,
      [t, jobKey, deviceId, jobId, command.id, actor]);
    await this.audit.append(m, { tenantId: t, actor, action: 'itops.agent_job_queued', targetType: 'agent_job', targetId: jobKey,
      payload: { deviceId, jobId, commandId: command.id } });
    return this.get(m, t, jobKey);
  }

  async get(m: EntityManager, t: string, jobKey: string, withRows = false) {
    if (!JOB_KEY_RE.test(jobKey)) throw new BadRequestException('jobKey is not valid.');
    const [r] = (await m.query(`${AgentJobsService.SELECT} WHERE j.tenant_id = $1 AND j.job_key = $2`, [t, jobKey])) ?? [];
    if (!r) throw new NotFoundException(`No agent job '${jobKey}'.`);
    const v = this.view(r);
    if (!withRows) return v;
    const out = (jsonOf<any>(r.result) ?? {}).output ?? {};
    return { ...v, rows: Array.isArray(out.rows) ? out.rows : [], error: out.error ?? null, catalogue: out.catalogue ?? null, durationMs: out.duration_ms ?? null };
  }

  async history(m: EntityManager, t: string, deviceId: string, q: Record<string, unknown>) {
    if (!DEVICE_RE.test(deviceId)) throw new BadRequestException('deviceId is not valid.');
    const rows = await m.query(`${AgentJobsService.SELECT} WHERE j.tenant_id = $1 AND j.device_id = $2 ORDER BY j.requested_at DESC LIMIT $3`,
      [t, deviceId, clampLimit(q.limit, 100, 1000)]);
    return { deviceId, items: (rows ?? []).map((r: any) => this.view(r)) };
  }

  /** Cancel while the command is still queued (not delivered): it is closed atomically, never sent. */
  async cancel(m: EntityManager, t: string, actor: string, jobKey: string) {
    const job = await this.get(m, t, jobKey);
    if (job.state !== 'pending') throw new BadRequestException(`Job ${jobKey} is ${job.state}; only a pending job (command not yet delivered) can be cancelled.`);
    const res = await m.query(`UPDATE agent_command SET status = 'expired', finished_at = now(), updated_at = now(),
        result = jsonb_build_object('status', 'expired', 'detail', 'cancelled by operator before delivery', 'cancelled_by', $3::text)
      WHERE tenant_id = $1 AND id = $2 AND status = 'queued' RETURNING id`, [t, job.commandId, actor]);
    const rows = returned(res);
    if (!rows?.length) throw new BadRequestException(`Job ${jobKey} was delivered to the agent before it could be cancelled.`);
    await m.query(`UPDATE itops_agent_job SET state = 'cancelled', cancelled_by = $3, cancelled_at = now() WHERE tenant_id = $1 AND job_key = $2`, [t, jobKey, actor]);
    await this.audit.append(m, { tenantId: t, actor, action: 'itops.agent_job_cancelled', targetType: 'agent_job', targetId: jobKey, payload: { commandId: job.commandId } });
    return this.get(m, t, jobKey);
  }
}

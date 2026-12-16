import { BadRequestException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { AgentPolicyService } from '../agent-control/agent-policy.service';
import { iso, returned } from './itops-sql';
import { composePatchSection, parseWindow, windowOpen } from './windows';

/**
 * Maintenance windows (decision 15), two people: one proposes
 * (`endpoint:write`), another approves (`response:approve`, never the
 * proposer; also a CHECK in the table). Approving or revoking publishes a
 * new signed agent policy for the window's device group whose `patch`
 * section lists every approved window of that group, every other section
 * copied unchanged. The agent's patch module then enforces them: it refuses
 * INSTALL_PATCHES outside its windows, and every install when it has none.
 */
@Injectable()
export class MaintenanceWindowService {
  constructor(private readonly audit: AuditService, private readonly policies: AgentPolicyService) {}

  private view(r: any) {
    return {
      id: r.id, name: r.name, deviceGroup: r.device_group ?? null, days: r.days, start: r.start_time, end: r.end_time,
      timezone: r.timezone, state: r.state, reason: r.reason, proposedBy: r.proposed_by, proposedAt: iso(r.proposed_at),
      approvedBy: r.approved_by ?? null, approvedAt: iso(r.approved_at), revokedBy: r.revoked_by ?? null, revokedAt: iso(r.revoked_at),
      policyVersion: r.policy_version ?? null,
      openNow: r.state === 'approved' ? windowOpen([{ days: r.days, start_time: r.start_time, end_time: r.end_time, timezone: r.timezone }]) : false,
    };
  }

  async list(m: EntityManager, t: string, q: Record<string, unknown>) {
    const state = typeof q.state === 'string' && ['proposed', 'approved', 'revoked'].includes(q.state) ? q.state : null;
    const rows = await m.query(`SELECT * FROM itops_maintenance_window WHERE tenant_id = $1 AND ($2::text IS NULL OR state = $2)
      ORDER BY (state = 'approved') DESC, proposed_at DESC LIMIT 500`, [t, state]);
    return { items: (rows ?? []).map((r: any) => this.view(r)),
      enforcement: 'Approved windows are published in the signed patch policy of their device group; the agent refuses installs outside them, and every install when a group has none.' };
  }

  async propose(m: EntityManager, t: string, actor: string, body: unknown) {
    const w = parseWindow(body);
    if (Array.isArray(w)) throw new BadRequestException({ type: 'https://securityiq/errors/invalid-window', title: 'Invalid maintenance window', status: 400, detail: w.join('; ') });
    const [r] = await m.query(`INSERT INTO itops_maintenance_window (tenant_id, name, device_group, days, start_time, end_time, timezone, reason, proposed_by)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING *`, [t, w.name, w.deviceGroup, w.days, w.start, w.end, w.timezone, w.reason, actor]);
    await this.audit.append(m, { tenantId: t, actor, action: 'itops.maintenance_window_proposed', targetType: 'maintenance_window', targetId: r.id,
      payload: { name: w.name, deviceGroup: w.deviceGroup, days: w.days, start: w.start, end: w.end, timezone: w.timezone } });
    return this.view(r);
  }

  private async find(m: EntityManager, t: string, id: string) {
    if (!/^[0-9a-f-]{36}$/i.test(id)) throw new BadRequestException('id must be a maintenance window id.');
    const [r] = (await m.query(`SELECT * FROM itops_maintenance_window WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, [t, id])) ?? [];
    if (!r) throw new NotFoundException(`No maintenance window '${id}'.`);
    return r;
  }

  /** Publish the group's patch section with its approved windows; returns the new policy version. */
  private async publish(m: EntityManager, t: string, actor: string, group: string | null, extraApprovedId?: string): Promise<string> {
    const windows = await m.query(`SELECT days, start_time, end_time, timezone FROM itops_maintenance_window
      WHERE tenant_id = $1 AND state = 'approved' AND device_group IS NOT DISTINCT FROM $2 OR (tenant_id = $1 AND id::text = $3)`, [t, group, extraApprovedId ?? '']);
    const current = await this.policies.targetFor(m, t, group);
    const sections: Record<string, string> = { ...(current?.sections ?? {}) };
    const patch = composePatchSection(sections.patch, windows ?? []);
    if (typeof patch === 'string') throw new BadRequestException(patch);
    sections.patch = JSON.stringify(patch);
    const p = await this.policies.publish(m, t, actor, sections, group);
    return String(p.version);
  }

  async approve(m: EntityManager, t: string, actor: string, id: string) {
    const r = await this.find(m, t, id);
    if (r.state !== 'proposed') throw new BadRequestException(`The window is ${r.state}; only a proposed window can be approved.`);
    if (r.proposed_by === actor) throw new ForbiddenException('Separation of duties: the person who proposed a maintenance window cannot approve it.');
    const version = await this.publish(m, t, actor, r.device_group ?? null, r.id);
    const [row] = returned(await m.query(`UPDATE itops_maintenance_window SET state = 'approved', approved_by = $3, approved_at = now(), policy_version = $4
      WHERE tenant_id = $1 AND id = $2 RETURNING *`, [t, id, actor, version]));
    await this.audit.append(m, { tenantId: t, actor, action: 'itops.maintenance_window_approved', targetType: 'maintenance_window', targetId: id,
      payload: { deviceGroup: r.device_group, policyVersion: version, proposedBy: r.proposed_by } });
    return this.view(row);
  }

  async revoke(m: EntityManager, t: string, actor: string, id: string, body: Record<string, unknown>) {
    const reason = typeof body?.reason === 'string' ? body.reason.trim().slice(0, 500) : '';
    if (!reason) throw new BadRequestException('A reason is required to revoke a maintenance window.');
    const r = await this.find(m, t, id);
    if (r.state === 'revoked') throw new BadRequestException('The window is already revoked.');
    const wasApproved = r.state === 'approved';
    await m.query(`UPDATE itops_maintenance_window SET state = 'revoked', revoked_by = $3, revoked_at = now(), reason = $4
      WHERE tenant_id = $1 AND id = $2`, [t, id, actor, reason]);
    // Revoking only narrows: no second person is needed (like ending a device-control exception early).
    const version = wasApproved ? await this.publish(m, t, actor, r.device_group ?? null) : null;
    const [row] = returned(await m.query(`UPDATE itops_maintenance_window SET policy_version = coalesce($3, policy_version) WHERE tenant_id = $1 AND id = $2 RETURNING *`, [t, id, version]));
    await this.audit.append(m, { tenantId: t, actor, action: 'itops.maintenance_window_revoked', targetType: 'maintenance_window', targetId: id,
      payload: { deviceGroup: r.device_group, reason, policyVersion: version } });
    return this.view(row);
  }
}

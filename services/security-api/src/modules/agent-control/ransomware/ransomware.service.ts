import { BadRequestException, Injectable } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../../common/audit/audit.service';
import { Principal } from '../../../common/auth/principal';
import { AgentPolicyService } from '../agent-policy.service';
import { parsePolicyGroup, PolicyGroupError } from '../wire/policy-target';
import { DETECTIONS_SQL, DEVICES_SQL, PREVENT_SIGNALS_SQL } from './ransomware-sql';
import { guardHealth, measurements, shapeDetection, validateRansomguardPolicy } from './ransomware-wire';

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);
const DEVICE_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const FILE_TYPES = ['file_modify', 'file_rename', 'file_delete'];

function group(v: unknown) {
  try {
    return parsePolicyGroup(v ?? null);
  } catch (err) {
    if (err instanceof PolicyGroupError) throw new BadRequestException(err.message);
    throw err;
  }
}

/**
 * Ransomware guard views and policy (decision 17, SME EPP-04;
 * docs/agent/BITLOCKER-RANSOMWARE.md 3): detections with the stopped tree,
 * files changed and measured times, per-device guard state, and the
 * `ransomguard` policy section. Console: Endpoint Security -> Ransomware.
 */
@Injectable()
export class RansomwareService {
  constructor(private readonly audit: AuditService, private readonly policies: AgentPolicyService) {}

  private since(days: unknown) {
    const n = Math.min(Math.max(Number(days) || 30, 1), 90);
    return { days: n, since: new Date(Date.now() - n * 86_400_000) };
  }

  async detections(m: EntityManager, tenantId: string, q: { days?: string; device?: string; limit?: string }) {
    const { days, since } = this.since(q.days);
    const device = q.device ?? '';
    if (device && !DEVICE_RE.test(device)) throw new BadRequestException('bad device id');
    const limit = Math.min(Math.max(Number(q.limit) || 200, 1), 1000);
    const rows = (await m.query(DETECTIONS_SQL, [tenantId, since, device, limit])) ?? [];
    return { window_days: days, items: rows.map(shapeDetection) };
  }

  async devices(m: EntityManager, tenantId: string) {
    const rows: any[] = (await m.query(DEVICES_SQL, [tenantId])) ?? [];
    return {
      items: rows.map((r) => ({ device_id: r.device_id, hostname: r.hostname, platform: r.platform, device_group: r.device_group ?? null,
        last_heartbeat_at: r.last_heartbeat_at, guard: guardHealth(r.module_health), last_detection_at: r.last_detection_at ?? null,
        last_rule: r.last_rule ?? null, last_stopped: r.last_status === 'blocked' })),
    };
  }

  async overview(m: EntityManager, tenantId: string, q: { days?: string }) {
    const { days, since } = this.since(q.days);
    const ds = ((await m.query(DETECTIONS_SQL, [tenantId, since, '', 5000])) ?? []).map(shapeDetection);
    const prevent = (await m.query(PREVENT_SIGNALS_SQL, [tenantId, since])) ?? [];
    const dev = await this.devices(m, tenantId);
    const byRule = (r: string) => ds.filter((d: any) => d.rule === r).length;
    return {
      window_days: days,
      detections: { total: ds.length, devices: new Set(ds.map((d: any) => d.device_id)).size,
        mass_encryption: byRule('ransomguard.mass_encryption'), shadow_copy_deletion: byRule('ransomguard.shadow_copy_deletion'),
        canary: byRule('ransomguard.canary'), stopped: ds.filter((d: any) => d.stopped).length,
        refused: ds.filter((d: any) => d.action === 'refused').length, detect_only: ds.filter((d: any) => d.action === 'detect_only').length },
      prevent_signals: Object.fromEntries(prevent.map((p: any) => [p.rule_id, p.n])),
      measurements: measurements(ds),
      guard: { devices: dev.items.length, protect: dev.items.filter((d) => d.guard.mode === 'protect').length,
        detect: dev.items.filter((d) => d.guard.mode === 'detect').length,
        not_reporting: dev.items.filter((d) => d.guard.state === 'unknown').length,
        degraded: dev.items.filter((d) => d.guard.state === 'degraded').length },
      recent: ds.slice(0, 10),
    };
  }

  async getPolicy(m: EntityManager, tenantId: string, groupInput: unknown) {
    const g = group(groupInput);
    const current = await this.policies.targetFor(m, tenantId, g);
    let section: unknown = null;
    try { section = current?.sections?.ransomguard ? JSON.parse(current.sections.ransomguard) : null; } catch { section = null; }
    return { device_group: g, policy_version: current ? String(current.version) : null, section };
  }

  async publishPolicy(m: EntityManager, p: Principal, body: unknown) {
    const b = isObj(body) ? body : {};
    if (!isObj(b.policy)) throw new BadRequestException('policy must be the ransomguard section object');
    const errs = validateRansomguardPolicy(b.policy);
    if (errs.length) throw new BadRequestException(`ransomguard policy: ${errs.slice(0, 10).join('; ')}`);
    const g = group(b.device_group);
    const current = await this.policies.targetFor(m, p.tenantId, g);
    const sections: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(current?.sections ?? {})) sections[k] = v;
    sections.ransomguard = JSON.stringify(b.policy);
    // On Windows the guard reads telemetry's attributed file events: say so
    // when the group's telemetry does not collect them, or add them when asked.
    const warnings: string[] = [];
    let tel: any = null;
    try { tel = typeof sections.telemetry === 'string' ? JSON.parse(sections.telemetry as string) : null; } catch { tel = null; }
    const missing = FILE_TYPES.filter((t) => !(Array.isArray(tel?.event_types) && tel.event_types.includes(t)));
    if ((b.policy as any).enabled === true && missing.length) {
      if (b.ensure_file_telemetry === true && tel && Array.isArray(tel.event_types)) {
        tel.event_types = [...tel.event_types, ...missing];
        sections.telemetry = JSON.stringify(tel);
      } else {
        warnings.push(`telemetry does not collect ${missing.join(', ')}: on Windows the guard sees no file activity (send ensure_file_telemetry: true to add them); Linux uses the guard's own sensor`);
      }
    }
    const pol = await this.policies.publish(m, p.tenantId, p.userId, sections, g);
    const pp = b.policy as Record<string, any>;
    await this.audit.append(m, {
      tenantId: p.tenantId, actor: p.userId, action: 'ransomguard.policy_published', targetType: 'agent_policy', targetId: String(pol.version),
      payload: { deviceGroup: g, enabled: pp.enabled === true, mode: pp.mode ?? 'detect', minFiles: pp.min_files ?? 10, window: pp.window ?? '10s',
        isolate: pp.isolate ?? 'recommend', allowProcesses: (pp.allow_processes ?? []).length },
    });
    return { device_group: g, version: String(pol.version), sections: Object.keys(sections), warnings };
  }
}

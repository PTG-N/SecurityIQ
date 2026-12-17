import { auditAppend } from './audit-payload';
import {
  BadRequestException, ConflictException, Injectable, Logger, NotFoundException, ServiceUnavailableException,
} from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { Principal } from '../../common/auth/principal';
import { SelfApprovalError } from '../../common/auth/separation-of-duties';
import { AgentCommandService, CommandRefusedError } from '../agent-control/agent-command.service';
import { AgentPolicyService } from '../agent-control/agent-policy.service';
import { returningRows } from '../agent-control/agent-tenancy';
import { TARGET_DEVICES_SQL } from '../agent-control/firewall/firewall-sql';
import { CommandKeyUnavailableError } from '../agent-control/keys/command-key.service';
import { BUILTINS, BUILTIN_LABELS, DetectorInput, DlpInputError, parseDetector, runDetectors, sectionDetector } from './dlp-detectors';
import {
  APPROVE_DLP_ROLLOUT_SQL, DELETE_DETECTOR_SQL, DLP_TOTALS_SQL, GET_DLP_ROLLOUT_SQL, GET_DLP_SETTINGS_SQL, INSERT_DLP_ROLLOUT_SQL,
  LAST_COMMAND_STATES_SQL, LIST_DETECTORS_SQL, LIST_DLP_ROLLOUTS_SQL, MARK_DLP_DISPATCHED_SQL, REJECT_DLP_ROLLOUT_SQL,
  SET_DETECTOR_ENABLED_SQL, UPSERT_DETECTOR_SQL, UPSERT_DLP_SETTINGS_SQL,
} from './perimeter-sql';
import { DEFAULT_DLP_SETTINGS, DlpSettings, KEY_RE, PerimeterInputError, composeDlpSection, parseDlpSettings } from './perimeter-wire';
import { PerimeterService, sum } from './perimeter.service';

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const note = (v: unknown) => (typeof v === 'string' ? v.slice(0, 2000) : '');
/** Rollouts reaching more than this many devices need a second person. */
export const DLP_SINGLE_PERSON_MAX_DEVICES = 1;

function bad<T>(fn: () => T): T {
  try {
    return fn();
  } catch (err) {
    if (err instanceof DlpInputError || err instanceof PerimeterInputError) throw new BadRequestException(err.message);
    throw err;
  }
}

/** What endpoint DLP does not see. Stated on every status answer. */
export const DLP_NOT_COVERED = [
  'browser uploads and web forms', 'email', 'cloud and SaaS applications', 'printing and the clipboard', 'network shares',
  'PDF and image-only documents (no OCR)', 'encrypted or password-protected files',
];

export function rowToDetector(r: any): DetectorInput {
  return {
    id: r.detector_key, name: r.name ?? '', kind: r.kind, builtin: r.builtin ?? undefined, keywords: r.keywords ?? undefined,
    pattern: r.pattern ?? undefined, case_sensitive: !!r.case_sensitive, min_matches: Number(r.min_matches), severity: r.severity,
  };
}

/**
 * Endpoint data loss prevention (decision 15): typed detectors, settings,
 * the composed `dlp` section, the APPLY_DLP_POLICY rollout and the
 * dlp_match events the agent reports.
 */
@Injectable()
export class DlpService {
  private readonly logger = new Logger('dlp');

  constructor(
    private readonly audit: AuditService,
    private readonly policies: AgentPolicyService,
    private readonly commands: AgentCommandService,
    private readonly perimeter: PerimeterService,
  ) {}

  // ── Detectors ───────────────────────────────────────────────────────────

  async listDetectors(m: EntityManager, tenantId: string) {
    return {
      items: (await m.query(LIST_DETECTORS_SQL, [tenantId])) ?? [],
      builtins: BUILTINS.map((b) => ({ builtin: b, label: BUILTIN_LABELS[b] })),
    };
  }

  async saveDetector(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const d = bad(() => parseDetector(body));
    const enabled = !(isObj(body) && body.enabled === false);
    const existing: any[] = (await m.query(LIST_DETECTORS_SQL, [tenantId])) ?? [];
    if (!existing.some((x) => x.detector_key === d.id) && existing.length >= 64) throw new BadRequestException('at most 64 detectors');
    const [row] = returningRows(await m.query(UPSERT_DETECTOR_SQL, [tenantId, d.id, d.name, d.kind, d.builtin ?? null, d.keywords ?? null,
      d.pattern ?? null, d.case_sensitive, d.min_matches, d.severity, enabled, actor]));
    await auditAppend(this.audit, m, { tenantId, actor, action: 'dlp.detector_saved', targetType: 'dlp_detector', targetId: d.id,
      payload: { kind: d.kind, builtin: d.builtin, keywords: d.keywords?.length, pattern_length: d.pattern?.length, min_matches: d.min_matches } });
    return row;
  }

  async setDetectorEnabled(m: EntityManager, tenantId: string, actor: string, key: string, body: unknown) {
    if (!KEY_RE.test(key)) throw new BadRequestException('bad detector key');
    const enabled = isObj(body) ? body.enabled : undefined;
    if (typeof enabled !== 'boolean') throw new BadRequestException('enabled must be true or false');
    const rows = returningRows(await m.query(SET_DETECTOR_ENABLED_SQL, [tenantId, key, enabled, actor]));
    if (!rows.length) throw new NotFoundException(`No detector ${key}.`);
    await auditAppend(this.audit, m, { tenantId, actor, action: `dlp.detector_${enabled ? 'enabled' : 'disabled'}`, targetType: 'dlp_detector', targetId: key });
    return rows[0];
  }

  async deleteDetector(m: EntityManager, tenantId: string, actor: string, key: string) {
    if (!KEY_RE.test(key)) throw new BadRequestException('bad detector key');
    const rows = returningRows(await m.query(DELETE_DETECTOR_SQL, [tenantId, key]));
    if (!rows.length) throw new NotFoundException(`No detector ${key}.`);
    await auditAppend(this.audit, m, { tenantId, actor, action: 'dlp.detector_deleted', targetType: 'dlp_detector', targetId: key });
    return { deleted: key };
  }

  /**
   * POST dlp/test: the enabled detectors (or `detectors` given inline, or
   * `detector_ids` of saved ones) on sample text, with the agent's rules.
   * Nothing is stored; the sample is not logged.
   */
  async test(m: EntityManager, tenantId: string, body: unknown) {
    const b = isObj(body) ? body : {};
    if (typeof b.text !== 'string') throw new BadRequestException('text is required');
    let ds: DetectorInput[];
    if (Array.isArray(b.detectors)) {
      if (b.detectors.length < 1 || b.detectors.length > 64) throw new BadRequestException('detectors: 1-64');
      ds = bad(() => b.detectors.map((d: unknown) => parseDetector(d)));
    } else {
      const rows: any[] = (await m.query(LIST_DETECTORS_SQL, [tenantId])) ?? [];
      const ids = Array.isArray(b.detector_ids) ? new Set(b.detector_ids.map(String)) : null;
      ds = rows.filter((r) => (ids ? ids.has(r.detector_key) : r.enabled)).map(rowToDetector);
      if (!ds.length) {
        return { results: [], would_report: false, total_matches: 0, severity: null,
          note: 'No enabled detectors: add one, or pass detectors inline.' };
      }
    }
    return { ...bad(() => runDetectors(ds, b.text)), note: 'Offsets refer to the sample only; the agent reports counts per detector, never positions or values.' };
  }

  // ── Settings and the agent section ──────────────────────────────────────

  async settings(m: EntityManager, tenantId: string): Promise<DlpSettings & { updated_by?: string; updated_at?: string }> {
    const [row] = (await m.query(GET_DLP_SETTINGS_SQL, [tenantId])) ?? [];
    return row ? { ...row, max_file_bytes: Number(row.max_file_bytes), max_files_per_minute: Number(row.max_files_per_minute) } : { ...DEFAULT_DLP_SETTINGS };
  }

  async saveSettings(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const current = await this.settings(m, tenantId);
    const s = bad(() => parseDlpSettings(body, current));
    const [row] = returningRows(await m.query(UPSERT_DLP_SETTINGS_SQL, [tenantId, s.enabled, s.watched_folders, s.extensions, s.max_file_bytes,
      s.max_files_per_minute, s.removable_enabled, s.removable_action, actor]));
    await auditAppend(this.audit, m, { tenantId, actor, action: 'dlp.settings_saved', targetType: 'dlp_settings', targetId: tenantId, payload: s });
    return row;
  }

  async section(m: EntityManager, tenantId: string) {
    const s = await this.settings(m, tenantId);
    const rows: any[] = (await m.query(LIST_DETECTORS_SQL, [tenantId])) ?? [];
    const ds = rows.filter((r) => r.enabled).map((r) => sectionDetector(rowToDetector(r)));
    return composeDlpSection(s, ds);
  }

  /** Publish the next policy version for a group with the composed `dlp` section (exact text, so its hash is what APPLY_DLP_POLICY names). */
  async publish(m: EntityManager, tenantId: string, actor: string, body: unknown) {
    const b = isObj(body) ? body : {};
    const group = typeof b.device_group === 'string' && b.device_group ? b.device_group : null;
    if (group !== null && !KEY_RE.test(group)) throw new BadRequestException('device_group is not a group');
    const composed = await this.section(m, tenantId);
    const current = await this.policies.targetFor(m, tenantId, group);
    const sections: Record<string, unknown> = { ...(current?.sections ?? {}), dlp: composed.text };
    const policy = await this.policies.publish(m, tenantId, actor, sections, group);
    await auditAppend(this.audit, m, { tenantId, actor, action: 'dlp.section_published', targetType: 'agent_policy', targetId: String(policy.version),
      payload: { deviceGroup: group, sha256: composed.sha256, detectors: (composed.section.detectors as unknown[]).length } });
    return { version: String(policy.version), device_group: group, sha256: composed.sha256, section: composed.section };
  }

  // ── Enforcement rollouts (APPLY_DLP_POLICY / REMOVE_DLP_POLICY) ─────────

  async listRollouts(m: EntityManager, tenantId: string, limit = 50) {
    return { items: (await m.query(LIST_DLP_ROLLOUTS_SQL, [tenantId, Math.min(Math.max(limit, 1), 200)])) ?? [] };
  }

  private async targets(m: EntityManager, tenantId: string, group: string | null): Promise<string[]> {
    return ((await m.query(TARGET_DEVICES_SQL, [tenantId, group])) ?? []).map((r: any) => String(r.device_id));
  }

  /**
   * Arm (apply) or disarm (remove) the removable-media block for a group.
   * `apply` names the section the group's devices hold now, which must
   * equal the composed one (publish first). One device: dispatched at once;
   * more: a different person approves.
   */
  async requestRollout(m: EntityManager, p: Principal, body: unknown) {
    const b = isObj(body) ? body : {};
    const action = b.action === 'remove' ? 'remove' : b.action === undefined || b.action === 'apply' ? 'apply' : null;
    if (!action) throw new BadRequestException('action must be apply or remove');
    const group = typeof b.device_group === 'string' && b.device_group ? b.device_group : null;
    if (group !== null && !KEY_RE.test(group)) throw new BadRequestException('device_group is not a group');
    let sha: string | null = null;
    if (action === 'apply') {
      const composed = await this.section(m, p.tenantId);
      const current = await this.policies.targetFor(m, p.tenantId, group);
      const held = current?.sections?.dlp;
      if (typeof held !== 'string' || held !== composed.text) {
        throw new ConflictException('The group does not hold the current dlp section yet: publish it first (POST integrations/dlp/publish).');
      }
      if (!composed.section.enabled) throw new BadRequestException('The dlp section is disabled; the agents would audit nothing.');
      sha = composed.sha256;
    }
    const devices = await this.targets(m, p.tenantId, group);
    const [row] = returningRows(await m.query(INSERT_DLP_ROLLOUT_SQL, [p.tenantId, action, group, sha, devices.length, note(b.reason), p.userId]));
    const needsApproval = devices.length > DLP_SINGLE_PERSON_MAX_DEVICES;
    await auditAppend(this.audit, m, { tenantId: p.tenantId, actor: p.userId, action: 'dlp.rollout_requested', targetType: 'dlp_rollout', targetId: row.id,
      payload: { action, sha256: sha, deviceGroup: group, targetDevices: devices.length, needsApproval } });
    if (needsApproval) return { ...row, needs_approval: true };
    return { ...(await this.dispatch(m, p.tenantId, p.userId, row.id)), needs_approval: false };
  }

  private async rollout(m: EntityManager, tenantId: string, id: string) {
    if (!UUID_RE.test(id)) throw new BadRequestException('bad rollout id');
    const [r] = (await m.query(GET_DLP_ROLLOUT_SQL, [tenantId, id])) ?? [];
    if (!r) throw new NotFoundException(`No DLP rollout ${id}.`);
    return r;
  }

  async approve(m: EntityManager, p: Principal, id: string, body: unknown) {
    const r = await this.rollout(m, p.tenantId, id);
    if (r.status !== 'pending_approval' || r.approved_by) throw new ConflictException(`Rollout ${id} is ${r.status}, not waiting for approval.`);
    if (r.requested_by === p.userId) throw new SelfApprovalError('DLP rollout', id);
    const done = returningRows(await m.query(APPROVE_DLP_ROLLOUT_SQL, [p.tenantId, id, p.userId, note(isObj(body) ? body.note : '')]));
    if (!done.length) throw new ConflictException(`Rollout ${id} was decided meanwhile.`);
    await auditAppend(this.audit, m, { tenantId: p.tenantId, actor: p.userId, action: 'dlp.rollout_approved', targetType: 'dlp_rollout', targetId: id,
      payload: { requestedBy: r.requested_by, action: r.action, sha256: r.section_sha256 } });
    return this.dispatch(m, p.tenantId, p.userId, id);
  }

  async reject(m: EntityManager, p: Principal, id: string, body: unknown) {
    await this.rollout(m, p.tenantId, id);
    const [row] = returningRows(await m.query(REJECT_DLP_ROLLOUT_SQL, [p.tenantId, id, p.userId, note(isObj(body) ? body.note : '')]));
    if (!row) throw new ConflictException(`Rollout ${id} is not waiting for approval.`);
    await auditAppend(this.audit, m, { tenantId: p.tenantId, actor: p.userId, action: 'dlp.rollout_rejected', targetType: 'dlp_rollout', targetId: id });
    return row;
  }

  private async dispatch(m: EntityManager, tenantId: string, actor: string, id: string) {
    const r = await this.rollout(m, tenantId, id);
    if (r.status !== 'pending_approval') throw new ConflictException(`Rollout ${id} is ${r.status}.`);
    if (r.target_devices > DLP_SINGLE_PERSON_MAX_DEVICES && !r.approved_by) throw new ConflictException(`Rollout ${id} waits for a second person.`);
    const type = r.action === 'apply' ? 'APPLY_DLP_POLICY' : 'REMOVE_DLP_POLICY';
    const params = r.action === 'apply' ? { policySha256: r.section_sha256 } : {};
    const issued: Array<{ device_id: string; command_id: string }> = [];
    const refused: Array<{ device_id: string; reason: string }> = [];
    for (const deviceId of await this.targets(m, tenantId, r.device_group ?? null)) {
      try {
        const c = await this.commands.issue(m, { tenantId, deviceId, type, params, approvalRef: r.id, actor: `dlp-rollout:${actor}` });
        issued.push({ device_id: deviceId, command_id: c.id });
      } catch (err) {
        if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
        if (err instanceof CommandRefusedError) { refused.push({ device_id: deviceId, reason: err.message }); continue; }
        throw err;
      }
    }
    const [row] = returningRows(await m.query(MARK_DLP_DISPATCHED_SQL, [tenantId, id, JSON.stringify({ issued, refused })]));
    await auditAppend(this.audit, m, { tenantId, actor, action: 'dlp.rollout_dispatched', targetType: 'dlp_rollout', targetId: id,
      payload: { type, sha256: r.section_sha256, issued: issued.length, refused: refused.length } });
    this.logger.log(`rollout ${id}: ${type} issued to ${issued.length} device(s), ${refused.length} refused`);
    return row;
  }

  // ── Events and status ───────────────────────────────────────────────────

  events(m: EntityManager, tenantId: string, q: Record<string, unknown>) {
    return this.perimeter.events(m, tenantId, ['dlp_match'], { limit: q.limit, device: q.device });
  }

  async status(m: EntityManager, tenantId: string) {
    const rows: any[] = (await m.query(LIST_DETECTORS_SQL, [tenantId])) ?? [];
    const settings = await this.settings(m, tenantId);
    const composed = composeDlpSection(settings, rows.filter((r) => r.enabled).map((r) => sectionDetector(rowToDetector(r))));
    const c = await this.perimeter.counts24h(m, tenantId);
    const [totals] = (await m.query(DLP_TOTALS_SQL, [tenantId])) ?? [{}];
    const cmd: any[] = (await m.query(LAST_COMMAND_STATES_SQL, [tenantId, ['APPLY_DLP_POLICY', 'REMOVE_DLP_POLICY']])) ?? [];
    return {
      detectors: { total: rows.length, enabled: rows.filter((r) => r.enabled).length,
        by_kind: { builtin: rows.filter((r) => r.kind === 'builtin').length, keywords: rows.filter((r) => r.kind === 'keywords').length,
          regex: rows.filter((r) => r.kind === 'regex').length } },
      settings, section_sha256: composed.sha256,
      health: await this.perimeter.moduleHealth(m, tenantId, ['dlp', 'devicecontrol']),
      enforcement_commands: cmd,
      devices_blocking_armed: cmd.filter((x) => x.type === 'APPLY_DLP_POLICY' && x.status === 'succeeded').reduce((n, x) => n + Number(x.devices), 0),
      last_24h: {
        matches: sum(c, (r) => r.event_type === 'dlp_match'),
        removable: sum(c, (r) => r.event_type === 'dlp_match' && r.channel === 'removable'),
        watched_folders: sum(c, (r) => r.event_type === 'dlp_match' && r.channel === 'watched_folder'),
        blocked: sum(c, (r) => r.event_type === 'dlp_match' && r.action === 'blocked'),
        block_failed: sum(c, (r) => r.event_type === 'dlp_match' && r.action === 'block_failed'),
      },
      all_time: totals ?? {},
      covers: ['files copied to removable media (mass storage seen by device control)', 'files in the watched folders of the policy'],
      not_covered: DLP_NOT_COVERED,
      reports: 'Detector ids and match counts per file; never content, matched values or snippets.',
      blocking: 'Optional and user mode: a matching copy on removable media is moved into the agent quarantine after the copy, '
        + 'only while APPLY_DLP_POLICY holds for the exact section. Restorable with RESTORE_FILE.',
      as_of: new Date().toISOString(),
    };
  }
}

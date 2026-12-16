import { BadRequestException, Injectable, NotFoundException, ServiceUnavailableException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { AgentCommandService } from '../agent-control/agent-command.service';
import { AgentPolicyService } from '../agent-control/agent-policy.service';
import { CommandKeyService, CommandKeyUnavailableError } from '../agent-control/keys/command-key.service';
import { verifyCommandSignature } from '../agent-control/wire/sigkey';
import { mustDevice, parseJson, reasonParam } from './detect-common';
import {
  ProfileDeviceState, canonicalJson, profileDeviceState, profileSha256, profileSigningBytes, sectionSha256, validateTelemetryProfile,
} from './telemetry-profile';

const GROUP_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const MAX_REFRESH = 500;

function groupParam(v: unknown): string | null {
  if (v === undefined || v === null || v === '') return null;
  if (typeof v !== 'string' || !GROUP_RE.test(v)) throw new BadRequestException('deviceGroup: 1-64 of A-Z a-z 0-9 . _ -, or null for the tenant default.');
  return v;
}

/**
 * Versioned, signed telemetry profiles (decision 15). Activating a version
 * (or rolling back to an older one) publishes a new signed agent policy for
 * the device group with the `telemetry` section replaced by the profile, and
 * sends REFRESH_POLICY (a verified command) to the group's active devices.
 * Device state compares what the agent reports applied with its target.
 */
@Injectable()
export class TelemetryProfileService {
  constructor(
    private readonly policies: AgentPolicyService,
    private readonly keys: CommandKeyService,
    private readonly commands: AgentCommandService,
    private readonly audit: AuditService,
  ) {}

  private shape(r: any, withDoc = true) {
    return {
      version: Number(r.version), name: r.name, description: r.description ?? null, sha256: r.sha256,
      createdBy: r.created_by, createdAt: r.created_at,
      eventTypes: parseJson<any>(r.document)?.event_types ?? [],
      ...(withDoc ? { document: parseJson(r.document), signature: r.signature } : {}),
    };
  }

  async list(m: EntityManager, tenantId: string) {
    const rows = await m.query(`SELECT * FROM detect_telemetry_profile WHERE tenant_id = $1 ORDER BY version DESC LIMIT 200`, [tenantId]);
    const acts = await m.query(
      `SELECT DISTINCT ON (coalesce(device_group, '')) profile_version, device_group, policy_version, activated_by, activated_at, reason
         FROM detect_telemetry_activation WHERE tenant_id = $1 ORDER BY coalesce(device_group, ''), activated_at DESC`, [tenantId]);
    return {
      items: (rows ?? []).map((r: any) => ({ ...this.shape(r, false),
        activeFor: (acts ?? []).filter((a: any) => Number(a.profile_version) === Number(r.version)).map((a: any) => a.device_group ?? 'default') })),
      activations: (acts ?? []).map((a: any) => ({ profileVersion: Number(a.profile_version), deviceGroup: a.device_group,
        policyVersion: String(a.policy_version), activatedBy: a.activated_by, activatedAt: a.activated_at, reason: a.reason })),
    };
  }

  async get(m: EntityManager, tenantId: string, version: string) {
    if (!/^\d{1,9}$/.test(String(version))) throw new BadRequestException('version must be a positive integer.');
    const [r] = (await m.query(`SELECT * FROM detect_telemetry_profile WHERE tenant_id = $1 AND version = $2`, [tenantId, Number(version)])) ?? [];
    if (!r) throw new NotFoundException(`No telemetry profile version ${version}.`);
    const history = await m.query(
      `SELECT device_group, policy_version, activated_by, activated_at, reason, refresh_commands FROM detect_telemetry_activation
        WHERE tenant_id = $1 AND profile_version = $2 ORDER BY activated_at DESC LIMIT 50`, [tenantId, Number(version)]);
    let signatureValid: boolean | null = null;
    try {
      const signer = await this.keys.tenantSigner(m, tenantId);
      signatureValid = verifyCommandSignature(signer.publicKeyBytes(), profileSigningBytes(tenantId, Number(r.version), r.sha256),
        Buffer.from(r.signature, 'base64'));
    } catch { signatureValid = null; }
    const docSha = profileSha256(parseJson(r.document));
    return { ...this.shape(r), integrity: { documentMatchesSha256: docSha === r.sha256, signatureValid },
      activations: (history ?? []).map((a: any) => ({ deviceGroup: a.device_group, policyVersion: String(a.policy_version), activatedBy: a.activated_by,
        activatedAt: a.activated_at, reason: a.reason, refreshCommands: a.refresh_commands })) };
  }

  async publish(m: EntityManager, tenantId: string, actor: string, body: any) {
    const name = typeof body?.name === 'string' ? body.name.trim() : '';
    if (!name || name.length > 128) throw new BadRequestException('name is required (at most 128 characters).');
    const description = typeof body?.description === 'string' ? body.description.slice(0, 1000) : null;
    const doc = body?.document;
    const errs = validateTelemetryProfile(doc);
    if (errs.length) throw new BadRequestException({ title: 'Invalid telemetry profile', status: 400, detail: errs.slice(0, 20).join('; '), errors: errs });
    const sha = profileSha256(doc);
    const [{ next }] = await m.query(`SELECT COALESCE(MAX(version), 0) + 1 AS next FROM detect_telemetry_profile WHERE tenant_id = $1`, [tenantId]);
    let signature: string;
    try {
      const signer = await this.keys.tenantSigner(m, tenantId);
      signature = (await signer.sign(profileSigningBytes(tenantId, Number(next), sha))).toString('base64');
    } catch (err) {
      if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
      throw err;
    }
    await m.query(
      `INSERT INTO detect_telemetry_profile (tenant_id, version, name, description, document, sha256, signature, created_by)
       VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8)`, [tenantId, Number(next), name, description, canonicalJson(doc), sha, signature, actor]);
    await this.audit.append(m, { tenantId, actor, action: 'detect.telemetry_profile_published', targetType: 'detect_telemetry_profile',
      targetId: String(next), payload: { name, sha256: sha, eventTypes: (doc as any).event_types } });
    return this.get(m, tenantId, String(next));
  }

  /** Activate (or roll back to) a version for a device group: new signed policy + REFRESH_POLICY to the group. */
  async activate(m: EntityManager, tenantId: string, actor: string, version: string, body: any, onlyDevice?: string) {
    const profile = await this.get(m, tenantId, version);
    if (!profile.integrity.documentMatchesSha256) throw new BadRequestException(`Profile ${version} does not match its SHA-256; refusing to activate.`);
    if (profile.integrity.signatureValid === false) throw new BadRequestException(`Profile ${version}'s signature does not verify with the tenant key; refusing to activate.`);
    const group = groupParam(body?.deviceGroup);
    const reason = reasonParam(body?.reason);
    const target = await this.policies.targetFor(m, tenantId, group);
    const sections: Record<string, string> = { ...((target?.sections ?? {}) as Record<string, string>) };
    sections.telemetry = canonicalJson(profile.document);
    const policy = await this.policies.publish(m, tenantId, actor, sections, group);
    const devices = onlyDevice ? [onlyDevice] : await this.devicesOnPolicy(m, tenantId, group);
    let refreshed = 0;
    const refused: { deviceId: string; reason: string }[] = [];
    for (const deviceId of devices.slice(0, MAX_REFRESH)) {
      try {
        await this.commands.issueOperatorCommand(m, { tenantId, deviceId, type: 'REFRESH_POLICY', params: {}, actor });
        refreshed++;
      } catch (err) {
        refused.push({ deviceId, reason: String((err as any)?.message ?? err).slice(0, 200) });
      }
    }
    await m.query(
      `INSERT INTO detect_telemetry_activation (tenant_id, profile_version, device_group, policy_version, reason, activated_by, refresh_commands)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`, [tenantId, profile.version, group, Number(policy.version), reason, actor, refreshed]);
    await this.audit.append(m, { tenantId, actor, action: 'detect.telemetry_profile_activated', targetType: 'detect_telemetry_profile',
      targetId: String(profile.version), payload: { deviceGroup: group, policyVersion: String(policy.version), reason, refreshed, refused: refused.length } });
    return { profileVersion: profile.version, deviceGroup: group, policyVersion: String(policy.version), refreshCommands: refreshed,
      devicesOnPolicy: devices.length, refused, note: devices.length > MAX_REFRESH
        ? `REFRESH_POLICY sent to the first ${MAX_REFRESH} devices; the rest receive the policy at their next session.` : null };
  }

  /** Active, enrolled devices whose target policy is the one published for `group`. */
  private async devicesOnPolicy(m: EntityManager, tenantId: string, group: string | null): Promise<string[]> {
    const rows = group === null
      ? await m.query(
        `SELECT a.device_id FROM device_agent a WHERE a.tenant_id = $1 AND a.status = 'active'
            AND (a.device_group IS NULL OR NOT EXISTS (SELECT 1 FROM agent_policy p WHERE p.tenant_id = a.tenant_id AND p.device_group = a.device_group))
          ORDER BY a.device_id`, [tenantId])
      : await m.query(`SELECT device_id FROM device_agent WHERE tenant_id = $1 AND status = 'active' AND device_group = $2 ORDER BY device_id`,
        [tenantId, group]);
    return (rows ?? []).map((r: any) => r.device_id);
  }

  private async sectionOf(m: EntityManager, tenantId: string, version: string | null, cache: Map<string, any>) {
    if (!version) return null;
    if (!cache.has(version)) {
      const [r] = (await m.query(`SELECT version, device_group, sections ->> 'telemetry' AS telemetry FROM agent_policy WHERE tenant_id = $1 AND version = $2`,
        [tenantId, version])) ?? [];
      cache.set(version, r ?? null);
    }
    return cache.get(version);
  }

  async deviceState(m: EntityManager, tenantId: string, deviceId: string, cache = new Map<string, any>(), acts?: any[]) {
    const d = await mustDevice(m, tenantId, deviceId);
    const target = await this.policies.targetFor(m, tenantId, d.device_group);
    const [hb] = (await m.query(`SELECT policy_version_applied, policy_errors, received_at FROM agent_heartbeat WHERE tenant_id = $1 AND device_id = $2`,
      [tenantId, d.device_id])) ?? [];
    const applied = hb?.policy_version_applied ? String(hb.policy_version_applied) : null;
    const appliedRow = await this.sectionOf(m, tenantId, applied, cache);
    const targetText = (target?.sections as any)?.telemetry ?? null;
    const errors = parseJson<Record<string, string>>(hb?.policy_errors) ?? {};
    const activations = acts ?? await m.query(
      `SELECT DISTINCT ON (coalesce(device_group, '')) profile_version, device_group, policy_version, activated_at
         FROM detect_telemetry_activation WHERE tenant_id = $1 ORDER BY coalesce(device_group, ''), activated_at DESC`, [tenantId]);
    const scope = target?.deviceGroup ?? null;
    const act = (activations ?? []).find((a: any) => (a.device_group ?? null) === scope) ?? null;
    let profile: any = null;
    if (act) {
      const [p] = (await m.query(`SELECT version, name, sha256 FROM detect_telemetry_profile WHERE tenant_id = $1 AND version = $2`,
        [tenantId, act.profile_version])) ?? [];
      profile = p ? { version: Number(p.version), name: p.name, sha256: p.sha256, activatedInPolicy: String(act.policy_version) } : null;
    }
    const targetSha = sectionSha256(targetText);
    const appliedSha = sectionSha256(appliedRow?.telemetry ?? null);
    let state: ProfileDeviceState = profileDeviceState({
      targetVersion: target ? String(target.version) : null, targetSha, appliedVersion: applied, appliedSha,
      telemetryError: errors.telemetry ?? null,
    });
    if (state === 'no_profile' && !target) state = 'no_profile';
    return {
      deviceId: d.device_id, hostname: d.hostname, deviceGroup: d.device_group, state,
      activeProfile: profile,
      targetPolicy: target ? { version: String(target.version), deviceGroup: target.deviceGroup ?? null, telemetrySha256: targetSha,
        matchesActiveProfile: profile ? targetSha === profile.sha256 : null } : null,
      appliedPolicy: applied ? { version: applied, telemetrySha256: appliedSha, reportedAt: hb?.received_at ?? null } : null,
      telemetryError: errors.telemetry ?? null,
      collecting: parseJson<any>(appliedRow?.telemetry)?.event_types ?? null,
    };
  }

  async devices(m: EntityManager, tenantId: string) {
    const rows = await m.query(`SELECT device_id FROM device_agent WHERE tenant_id = $1 AND status = 'active' ORDER BY device_id LIMIT 2000`, [tenantId]);
    const cache = new Map<string, any>();
    const acts = await m.query(
      `SELECT DISTINCT ON (coalesce(device_group, '')) profile_version, device_group, policy_version, activated_at
         FROM detect_telemetry_activation WHERE tenant_id = $1 ORDER BY coalesce(device_group, ''), activated_at DESC`, [tenantId]);
    const items = [];
    for (const r of rows ?? []) items.push(await this.deviceState(m, tenantId, r.device_id, cache, acts));
    const count = (s: string) => items.filter((i) => i.state === s).length;
    return {
      items, total: items.length,
      summary: { inSync: count('in_sync'), pending: count('pending'), drift: count('drift'), error: count('error'), unknown: count('unknown'),
        noProfile: count('no_profile') },
      compliancePercent: items.length ? Math.round((count('in_sync') / items.length) * 100) : null,
      dataState: items.length ? 'LIVE' : 'NO DATA',
    };
  }

  /** Apply on one device: activate for its group when a version is given, then REFRESH_POLICY that device. */
  async applyOnDevice(m: EntityManager, tenantId: string, actor: string, deviceId: string, body: any) {
    const d = await mustDevice(m, tenantId, deviceId);
    if (body?.version !== undefined && body?.version !== null) {
      const group = d.device_group ?? null;
      const others = (await this.devicesOnPolicy(m, tenantId, group)).filter((x) => x !== d.device_id);
      if (others.length && body?.confirmGroup !== true) {
        throw new BadRequestException(`Policy is per device group: activating version ${body.version} for ${d.device_id} also changes `
          + `${others.length} other device(s) of group ${group ?? 'default'}. Send confirmGroup: true to proceed.`);
      }
      const out = await this.activate(m, tenantId, actor, String(body.version), { deviceGroup: group, reason: body?.reason });
      return { ...out, device: await this.deviceState(m, tenantId, d.device_id) };
    }
    reasonParam(body?.reason);
    const c = await this.commands.issueOperatorCommand(m, { tenantId, deviceId: d.device_id, type: 'REFRESH_POLICY', params: {}, actor });
    return { commandId: c.id, device: await this.deviceState(m, tenantId, d.device_id) };
  }

  async check(m: EntityManager, tenantId: string, actor: string, deviceId: string) {
    const d = await mustDevice(m, tenantId, deviceId);
    const c = await this.commands.issueOperatorCommand(m, { tenantId, deviceId: d.device_id, type: 'REFRESH_POLICY', params: {}, actor });
    return { commandId: c.id, status: c.status, device: await this.deviceState(m, tenantId, d.device_id),
      note: 'The agent re-reads its policy and reports the version it applied (and any telemetry error) in its next heartbeat.' };
  }
}

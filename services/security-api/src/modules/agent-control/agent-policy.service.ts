import { BadRequestException, Injectable, ServiceUnavailableException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { AgentPolicy } from '../../entities';
import { CommandKeyService, CommandKeyUnavailableError } from './keys/command-key.service';
import { policySigningBytes } from './wire/canonical';
import { verifyCommandSignature } from './wire/sigkey';
import { checkPolicySectionPaths } from './wire/policy-paths';
import { checkAutoQuarantinePolicy } from './wire/auto-quarantine';
import { validateDeviceControlPolicy } from './device-control/device-control-wire';
import { validateExperiencePolicy } from './experience/experience-wire';
import { LIST_POLICIES_SQL, PolicyGroupError, TARGET_POLICY_SQL, parsePolicyGroup } from './wire/policy-target';

/** Policy as sent: section bytes and signature base64 (proto JSON `bytes`). */
export interface WirePolicy {
  version: string;
  sections: Record<string, string>;
  signature: string;
}

/**
 * Sections are keyed by module name (docs/agent/CONTRACTS.md "Policy
 * sections"). A closed list: a section no module reads is a typo, and a
 * silently ignored policy is worse than a refused one.
 */
export const POLICY_SECTIONS = ['posture', 'telemetry', 'respond', 'prevent', 'inventory', 'patch', 'software', 'collect', 'agent',
  // Decision 14 (batch Z): private access and web filtering.
  'access', 'webfilter',
  // Decision 14 (batch F1): device control.
  'devicecontrol',
  // Decision 14 (batch F3): configuration enforcement settings (the baseline itself is a command).
  'config',
  // Decision 14 (batch F2): managed host firewall (docs/agent/HOST-FIREWALL.md).
  'firewall',
  // Decision 14 (batch D1): digital experience monitoring (docs/agent/EXPERIENCE.md).
  'experience',
  // Decision 15: endpoint network-threat detection and data loss prevention (docs/agent/scope/netdata.md).
  'netdetect', 'dlp',
  // Decision 14 (batch D2): remote assistance, view only (docs/agent/REMOTE-ASSISTANCE.md).
  'assist',
  // Decision 17 (SME EPP-01): Windows App Control, written only by an App Control rollout (docs/agent/APP-CONTROL.md).
  'appcontrol',
  // Decision 17 (SME MGT-02.1, EPP-04): BitLocker escrow and the ransomware guard (docs/agent/BITLOCKER-RANSOMWARE.md).
  'bitlocker', 'ransomguard',
  // Lane agentctl: agent control and guardrails (docs/agent/AGENT-CONTROL-GUARDRAILS.md),
  // composed by the agent-guard module.
  'agentctl'];
const MAX_POLICY_BYTES = 256 * 1024;
/** Re-signed policies kept per (tenant, version, key) so a rotation does not re-sign per poll. */
const RESIGNED_CACHE_MAX = 1000;

/**
 * Publishes signed agent policy. Each version is immutable (the database
 * refuses UPDATE/DELETE); a change is a new, higher version.
 *
 * The server does not interpret section contents — each module owns its
 * schema and validates it — but it guarantees each section is JSON, refuses
 * unsafe paths in the documented path keys (SR-04, wire/policy-paths.ts),
 * checks `prevent.auto_quarantine` (decision 10, wire/auto-quarantine.ts),
 * and signs the exact bytes it stores and sends.
 */
@Injectable()
export class AgentPolicyService {
  private readonly resigned = new Map<string, string>();

  constructor(
    private readonly keys: CommandKeyService,
    private readonly audit: AuditService,
  ) {}

  toWire(p: AgentPolicy): WirePolicy {
    const sections: Record<string, string> = {};
    for (const [name, text] of Object.entries(p.sections ?? {})) sections[name] = Buffer.from(text, 'utf8').toString('base64');
    return { version: String(p.version), sections, signature: p.signature };
  }

  /**
   * The policy as sent to ONE device, signed by that device's key (SR-22).
   * The stored signature is used when it verifies with that key; otherwise
   * (a rotation since publishing) the same bytes are signed again with it.
   * Throws CommandKeyUnavailableError (incl. DeviceKeyRefusedError) when
   * nothing may be signed for the device.
   */
  async toWireForDevice(manager: EntityManager, p: AgentPolicy, tenantId: string, deviceId: string, now = new Date()): Promise<WirePolicy> {
    const wire = this.toWire(p);
    const { signer, keySha256 } = await this.keys.signerForDevice(manager, tenantId, deviceId, now);
    const bytes: Record<string, Buffer> = {};
    for (const [k, v] of Object.entries(p.sections ?? {})) bytes[k] = Buffer.from(v, 'utf8');
    const tbs = policySigningBytes(String(p.version), bytes);
    if (p.signature && verifyCommandSignature(signer.publicKeyBytes(), tbs, Buffer.from(p.signature, 'base64'))) return wire;
    const cacheKey = `${tenantId}|${p.version}|${keySha256}`;
    let signature = this.resigned.get(cacheKey);
    if (!signature || !verifyCommandSignature(signer.publicKeyBytes(), tbs, Buffer.from(signature, 'base64'))) {
      signature = (await signer.sign(tbs)).toString('base64');
      if (this.resigned.size >= RESIGNED_CACHE_MAX) this.resigned.delete(this.resigned.keys().next().value as string);
      this.resigned.set(cacheKey, signature);
    }
    return { ...wire, signature };
  }

  /** Normalise operator input into name → exact JSON text. */
  static sectionsFrom(input: unknown): Record<string, string> {
    if (typeof input !== 'object' || input === null || Array.isArray(input)) {
      throw new BadRequestException('sections must be an object keyed by module name.');
    }
    const out: Record<string, string> = {};
    let total = 0;
    for (const [name, value] of Object.entries(input as Record<string, unknown>)) {
      if (!POLICY_SECTIONS.includes(name)) {
        throw new BadRequestException(`Unknown policy section '${name}'. Allowed: ${POLICY_SECTIONS.join(', ')}.`);
      }
      let text: string;
      let parsed: unknown = value;
      if (typeof value === 'string') {
        try { parsed = JSON.parse(value); } catch { throw new BadRequestException(`Section '${name}' is not valid JSON.`); }
        text = value;
      } else {
        text = JSON.stringify(value);
      }
      // SR-04: no UNC, device or namespace path is signed into a policy.
      const pathErrors = checkPolicySectionPaths(name, parsed);
      if (pathErrors.length) throw new BadRequestException(`Section '${name}': ${pathErrors.slice(0, 10).join('; ')}.`);
      // Decision 10: automatic quarantine is a device change without a
      // command, so its keys are checked before the policy is signed.
      // Decision 14 F1: a device control section is checked like the agent
      // checks it, so nothing it would refuse is signed.
      if (name === 'devicecontrol') {
        const dcErrors = validateDeviceControlPolicy(parsed);
        if (dcErrors.length) throw new BadRequestException(`Section 'devicecontrol': ${dcErrors.slice(0, 10).join('; ')}.`);
      }
      // Decision 14 D1: the experience section (probe targets) is checked as
      // the agent checks it: https only, no unknown keys.
      if (name === 'experience') {
        const exErrors = validateExperiencePolicy(parsed);
        if (exErrors.length) throw new BadRequestException(`Section 'experience': ${exErrors.slice(0, 10).join('; ')}.`);
      }
      if (name === 'prevent') {
        const aqErrors = checkAutoQuarantinePolicy(parsed);
        if (aqErrors.length) throw new BadRequestException(`Section 'prevent': ${aqErrors.slice(0, 10).join('; ')}.`);
      }
      total += Buffer.byteLength(text, 'utf8');
      out[name] = text;
    }
    if (total > MAX_POLICY_BYTES) throw new BadRequestException(`Policy exceeds ${MAX_POLICY_BYTES} bytes.`);
    return out;
  }

  /**
   * The policy `deviceGroup`'s devices receive: the group's newest when the
   * group has one, else the newest tenant default (wire/policy-target.ts).
   */
  async targetFor(manager: EntityManager, tenantId: string, deviceGroup: string | null | undefined): Promise<AgentPolicy | null> {
    const [row] = (await manager.query(TARGET_POLICY_SQL, [tenantId, deviceGroup ?? null])) ?? [];
    if (!row) return null;
    const sections = typeof row.sections === 'string' ? JSON.parse(row.sections) : row.sections;
    return {
      id: row.id, tenantId: row.tenant_id, version: String(row.version), sections, signature: row.signature,
      deviceGroup: row.device_group ?? null, createdBy: row.created_by, createdAt: row.created_at,
    } as AgentPolicy;
  }

  /** Published policies, newest first: version, group, section names, author. */
  async list(manager: EntityManager, tenantId: string, limit = 50) {
    const rows = await manager.query(LIST_POLICIES_SQL, [tenantId, Math.min(Math.max(limit, 1), 500)]);
    return (rows ?? []).map((r: any) => ({
      version: String(r.version), device_group: r.device_group ?? null,
      sections: Object.keys((typeof r.sections === 'string' ? JSON.parse(r.sections) : r.sections) ?? {}),
      created_by: r.created_by, created_at: r.created_at,
    }));
  }

  /**
   * Publish the next version. `deviceGroup` null (default) targets every
   * device without a group policy; a group name targets only that group's
   * devices (devices enrolled with a token of that `device_group`).
   */
  async publish(manager: EntityManager, tenantId: string, actor: string, input: unknown, deviceGroupInput: unknown = null): Promise<AgentPolicy> {
    const sections = AgentPolicyService.sectionsFrom(input);
    let deviceGroup: string | null;
    try {
      deviceGroup = parsePolicyGroup(deviceGroupInput);
    } catch (err) {
      if (err instanceof PolicyGroupError) throw new BadRequestException(err.message);
      throw err;
    }
    const [{ next }] = await manager.query(
      'SELECT COALESCE(MAX(version), 0) + 1 AS next FROM agent_policy WHERE tenant_id = $1', [tenantId],
    );
    const version = String(next);
    const bytes: Record<string, Buffer> = {};
    for (const [k, v] of Object.entries(sections)) bytes[k] = Buffer.from(v, 'utf8');
    let signature: string;
    try {
      // The tenant-wide key (SR-22: the new key from not_before on); each
      // device still gets it signed by its own key at delivery.
      const signer = await this.keys.tenantSigner(manager, tenantId);
      signature = (await signer.sign(policySigningBytes(version, bytes))).toString('base64');
    } catch (err) {
      if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
      throw err;
    }
    const policy = manager.create(AgentPolicy, { tenantId, version, sections, signature, createdBy: actor, deviceGroup });
    await manager.insert(AgentPolicy, policy);
    await this.audit.append(manager, {
      tenantId, actor, action: 'agent.policy_published', targetType: 'agent_policy', targetId: version,
      payload: { sections: Object.keys(sections), deviceGroup },
    });
    return policy;
  }
}

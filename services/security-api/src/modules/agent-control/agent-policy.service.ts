import { BadRequestException, Injectable, ServiceUnavailableException } from '@nestjs/common';
import { EntityManager } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { AgentPolicy } from '../../entities';
import { CommandKeyService, CommandKeyUnavailableError } from './keys/command-key.service';
import { policySigningBytes } from './wire/canonical';
import { verifyCommandSignature } from './wire/sigkey';
import { checkPolicySectionPaths } from './wire/policy-paths';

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
export const POLICY_SECTIONS = ['posture', 'telemetry', 'respond', 'prevent', 'inventory', 'patch', 'software', 'collect', 'agent'];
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
      total += Buffer.byteLength(text, 'utf8');
      out[name] = text;
    }
    if (total > MAX_POLICY_BYTES) throw new BadRequestException(`Policy exceeds ${MAX_POLICY_BYTES} bytes.`);
    return out;
  }

  async publish(manager: EntityManager, tenantId: string, actor: string, input: unknown): Promise<AgentPolicy> {
    const sections = AgentPolicyService.sectionsFrom(input);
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
    const policy = manager.create(AgentPolicy, { tenantId, version, sections, signature, createdBy: actor });
    await manager.insert(AgentPolicy, policy);
    await this.audit.append(manager, {
      tenantId, actor, action: 'agent.policy_published', targetType: 'agent_policy', targetId: version,
      payload: { sections: Object.keys(sections) },
    });
    return policy;
  }
}

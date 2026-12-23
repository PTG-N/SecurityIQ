import {
  BadRequestException, ConflictException, Inject, Injectable, Logger, NotFoundException, Optional, ServiceUnavailableException,
} from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { randomUUID } from 'crypto';
import { DataSource, EntityManager, In } from 'typeorm';
import { AuditService } from '../../common/audit/audit.service';
import { TenantContext } from '../../common/tenancy/tenant-context';
import {
  AgentCommand, AgentHeartbeat, DeviceAgent, Evidence, ResponseAction, Tenant,
} from '../../entities';
import { ACTION_CATALOGUE, ActionType } from '../response/action-catalogue';
import type { DispatchContext, DispatchResult } from '../response/dispatcher.service';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from './agent-control.config';
import { AgentWakeupService } from './agent-wakeup.service';
import { ArtifactStore, softwarePackageAvailable } from './artifacts/artifact-store';
import { AgentTenantSettingsService } from './agent-tenant-settings.service';
import { AgentSoftwareCatalogService } from './agent-software-catalog.service';
import { AgentDeviceContext, bindTenant, returningRows, rfc3339 } from './agent-tenancy';
import { CommandKeyService, CommandKeyUnavailableError, DeviceKeyRefusedError } from './keys/command-key.service';
import { CONSUME_APPROVAL_SQL, EXPLICIT_APPROVAL_SQL, GATED_APPROVAL_SQL } from './wire/approval-sql';
import { approvalParamsMatch } from './wire/approval-binding';
import { AUTO_QUARANTINE_ITEM_SQL, OPEN_OR_DONE_RESTORE_SQL } from './wire/auto-quarantine';
import { NEWER_SAME_COMMAND_SQL, OPEN_OR_DONE_REVERSAL_SQL, REVERSAL_TYPES, SUPERSEDED_BY_KEY, planReversal } from './wire/reversal';
import { WireCommand, signCommand, toWireCommand } from './wire/command-wire';
import { TARGET_POLICY_SQL } from './wire/policy-target';
import { AGENT_COMMAND_GUARD, CommandGuard, GuardRefusedError } from './wire/guard-hooks';
import { checkExceptionExpiry, maxExceptionHours } from './device-control/device-control-wire';
import {
  AGENT_COMMAND_CATALOGUE, AGENT_GATED_OPERATIONS, commandNeedsApproval, AGENT_RESPONSE_ACTIONS, AgentCommandType, GATED_OPERATION_MODULE,
  MAX_COMMAND_LIFETIME_SECONDS,
  isAgentCommandType, toAgentParams, validateAgentParams,
} from './wire/catalogue';
import {
  CLOSE_REVOKED_DEVICE_COMMANDS_SQL, NO_FINAL_RESULT_DETAIL, OPEN_STATUSES, failOverdueAcceptedSql, TERMINAL_STATUSES, UNFINISHED_STATUSES, acceptedDeadline, applyResult,
  commandLifetimeSeconds, isDeliverable, normaliseResultStatus, responseEligibility,
} from './wire/queue';
import type { AgentCommandStatus } from './wire/queue';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_DETAIL = 4096;
const MAX_OUTPUT_BYTES = 64 * 1024;

/** The order evaluateDecisionGates runs its gates; the last one names the approval. */
const FINAL_GATE = 'owner_review';

export interface IssueCommandInput {
  tenantId: string;
  deviceId: string;
  type: string;
  params?: Record<string, unknown>;
  /** decision_gate_evaluation id. Required when the catalogue says NeedsApproval. */
  approvalRef?: string;
  responseActionId?: string | null;
  lifetimeSeconds?: number;
  /** Who asked: a user id, or 'dispatcher'. Recorded and audited. */
  actor: string;
}

// Re-exported: the wire shape lives with the dependency-free wire code.
export { toWireCommand };
export type { WireCommand };

export class CommandRefusedError extends Error {}

/**
 * Builds, validates, signs and queues agent commands, and records their results.
 *
 * The rules (docs/agent/WIRE.md "Server rules before issuing a command"):
 * - the type is in the agent catalogue and, if the server ACTION_CATALOGUE
 *   lists it, is `edr_delegate` there (a gated operation: `agent_operation`);
 * - parameters are exactly as the agent spec declares them;
 * - commands that need approval carry a PASSED decision_gate_evaluation id;
 *   for a gated operation (software, patches, artefact collection) it must
 *   approve a response action of the SAME type for the SAME device, with
 *   every gate of that evaluation passed;
 * - INSTALL_SOFTWARE names a package the artefact store can serve for the
 *   device's platform: a valid manifest and bytes matching it (decision 4);
 * - the lifetime is at most 15 minutes and the signature covers it.
 */
/**
 * SR-24 (security review): an agent's CommandResult is the endpoint's own
 * report. It is stored as self-reported evidence, additively:
 *
 * - `authority: 'self_reported'` (a new value; the column is free text with
 *   no CHECK constraint, so no migration), never 'authoritative';
 * - `subject_type: 'endpoint_self_report'` with the device id as subject:
 *   still found by the incident view (which reads by subject id), but NOT by
 *   the identity-confidence rescoring, which reads only subject_type
 *   'endpoint' per source system (connectors/normalizer.service.ts) and would
 *   otherwise count it as fresh, authoritative identity evidence;
 * - `confidence` 0.5 and `body.selfReported` / `body.verification`, so a
 *   reader that does not know the new authority still sees what it is.
 *
 * The response action's `verification_status` is left alone: "the agent
 * says it did it" is not "verified". Rows written before this change keep
 * their values (proposal control-plane-sr24-self-reported-results.md).
 */
export const SELF_REPORTED_AUTHORITY = 'self_reported';
export const SELF_REPORT_SUBJECT_TYPE = 'endpoint_self_report';
export const SELF_REPORTED_VERIFICATION = 'unverified_self_report';
export const SELF_REPORTED_CONFIDENCE = 0.5;

export function agentResultEvidence(
  tenantId: string, action: { actionKey: string; actionType: string; targetType: string; targetId: string },
  commandId: string, status: string, succeeded: boolean, detail: string, now = new Date(),
) {
  return {
    tenantId,
    evidenceType: 'remediation_result',
    subjectType: SELF_REPORT_SUBJECT_TYPE,
    subjectId: action.targetId,
    sourceSystem: 'securityiq-agent',
    authority: SELF_REPORTED_AUTHORITY,
    body: {
      actionKey: action.actionKey, actionType: action.actionType, commandId, status, succeeded, detail,
      targetType: action.targetType,
      selfReported: true,
      verification: SELF_REPORTED_VERIFICATION,
      note: 'Reported by the endpoint itself (SR-24). Confirm containment from another source before treating it as verified.',
    },
    sensitivity: 'internal' as const,
    validFrom: now, validTo: null, observedAt: now,
    source: `agent-command/${commandId}`,
    confidence: SELF_REPORTED_CONFIDENCE,
  };
}

@Injectable()
export class AgentCommandService {
  private readonly logger = new Logger('agent-command');

  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    @Inject(AGENT_CONTROL_CONFIG) private readonly config: AgentControlConfig,
    private readonly keys: CommandKeyService,
    private readonly audit: AuditService,
    private readonly wakeup: AgentWakeupService,
    private readonly ctx: TenantContext,
    @Optional() private readonly artifacts?: ArtifactStore,
    @Optional() private readonly settings?: AgentTenantSettingsService,
    @Optional() private readonly catalog?: AgentSoftwareCatalogService,
    // Lane agentctl: guardrails (kill switches, safe mode, protected
    // assets, rate limits, blast radius); absent without the agent-guard module.
    @Optional() @Inject(AGENT_COMMAND_GUARD) private readonly guard?: CommandGuard,
  ) {}

  /**
   * Issue one command inside `manager`'s transaction (tenant already bound).
   * Throws CommandRefusedError with a plain reason on any rule violation and
   * CommandKeyUnavailableError when nothing can sign — never signs a default.
   */
  async issue(manager: EntityManager, input: IssueCommandInput, internal: { reversal?: boolean } = {}): Promise<AgentCommand> {
    const { tenantId, deviceId, type } = input;
    if (!isAgentCommandType(type)) throw new CommandRefusedError(`'${type}' is not in the agent command catalogue.`);
    // Only issueReversal passes `reversal`, and only for a reversal type: it
    // has checked the original gate-approved action itself (wire/reversal.ts).
    const reversal = internal.reversal === true;
    if (reversal && !REVERSAL_TYPES.includes(type)) throw new CommandRefusedError(`${type} is not a reversal.`);
    const spec = AGENT_COMMAND_CATALOGUE[type];

    const serverSpec = (ACTION_CATALOGUE as Record<string, { mode: string }>)[type];
    const expectedMode = AGENT_GATED_OPERATIONS.includes(type) ? 'agent_operation' : 'edr_delegate';
    if (serverSpec && serverSpec.mode !== expectedMode) {
      throw new CommandRefusedError(`${type} is a '${serverSpec.mode}' action in the server catalogue, not '${expectedMode}'.`);
    }

    const params = toAgentParams(input.params);
    const errors = validateAgentParams(type, params);
    if (errors.length) throw new CommandRefusedError(`Invalid parameters for ${type}: ${errors.join('; ')}.`);

    const approvalRef = input.approvalRef ?? '';
    let responseActionId = input.responseActionId ?? null;
    let approval: { responseActionId: string } | null = null;
    if (reversal) {
      if (!UUID_RE.test(approvalRef)) throw new CommandRefusedError(`${type} requires the original action's approval reference.`);
    } else if (spec.needsApproval || commandNeedsApproval(type, params)) {
      // Batch F3: APPLY_CONFIG_BASELINE with a high-impact item needs the
      // same approval as a gated operation, bound to exactly its items.
      // SR-02 / SR-17: every approval-needing command (gated operation or
      // edr_delegate response action) needs a passed, recent evaluation of a
      // response action of THIS type for THIS device, with exactly these
      // parameters, and spends it (single use, below).
      if (!UUID_RE.test(approvalRef)) throw new CommandRefusedError(`${type} requires a decision-gate approval reference.`);
      const approved = await this.approvalFor(manager, tenantId, deviceId, type, approvalRef);
      if (!approved) {
        throw new CommandRefusedError(`Approval reference ${approvalRef} is not a passed decision-gate evaluation approving ${type} for ${deviceId} `
          + `within the last ${this.approvalMaxAgeMinutes} minutes.`);
      }
      // The approval and the action the command settles must be the same.
      if (responseActionId && responseActionId !== approved.responseActionId) {
        throw new CommandRefusedError(`Approval reference ${approvalRef} approves another response action, not ${responseActionId}.`);
      }
      if (!approvalParamsMatch(type, approved.parameters, params)) {
        throw new CommandRefusedError(`Approval reference ${approvalRef} approves ${type} with other parameters; issue exactly the approved parameters.`);
      }
      responseActionId = approved.responseActionId;
      approval = approved;
    }

    const lifetime = commandLifetimeSeconds(input.lifetimeSeconds, this.config.commandLifetimeSeconds, MAX_COMMAND_LIFETIME_SECONDS);
    if (!lifetime) throw new CommandRefusedError(`Command lifetime must be 1–${MAX_COMMAND_LIFETIME_SECONDS} seconds.`);

    const agent = await manager.findOne(DeviceAgent, { where: { tenantId, deviceId } });
    if (!agent || agent.status !== 'active') throw new CommandRefusedError(`Device ${deviceId} has no active enrolled agent.`);
    // SR-04: paths again, in the absolute form of the device's own OS
    // (pathsafe.ForOS): a POSIX path for a Windows agent, or a drive path
    // for a Linux one, is refused here rather than by the agent.
    const osErrors = validateAgentParams(type, params, agent.platform);
    if (osErrors.length) throw new CommandRefusedError(`Invalid parameters for ${type} on ${agent.platform}: ${osErrors.join('; ')}.`);

    if (type === 'ALLOW_DEVICE_TEMPORARILY') {
      // Decision 14 F1: within the device's own policy (max_exception_hours)
      // and the agent's 7-day cap, and not already expired.
      const [target] = (await manager.query(TARGET_POLICY_SQL, [tenantId, agent.deviceGroup ?? null])) ?? [];
      const sections = target ? (typeof target.sections === 'string' ? JSON.parse(target.sections) : target.sections) : null;
      let dc: any = null;
      try { dc = typeof sections?.devicecontrol === 'string' ? JSON.parse(sections.devicecontrol) : null; } catch { dc = null; }
      const why = checkExceptionExpiry(params.expiresAt, Date.now(), maxExceptionHours(dc));
      if (why) throw new CommandRefusedError(`ALLOW_DEVICE_TEMPORARILY refused: ${why}.`);
    }
    if ((type === 'INSTALL_SOFTWARE' || type === 'UNINSTALL_SOFTWARE') && this.catalog
      && !(await this.catalog.publishedFor(manager, tenantId, params.softwareId, agent.platform))) {
      // SR-08: only packages THIS tenant published (the store is shared).
      throw new CommandRefusedError(`No software package '${params.softwareId}' published by this tenant for ${agent.platform}.`);
    }
    if (type === 'INSTALL_SOFTWARE') {
      // The package is two signed artefacts (manifest + bytes, version =
      // softwareId). Refuse a command the agent could only fail: no store, no
      // valid manifest for the platform, or no package matching it.
      // The tenant may cap package size below the server's (agent_tenant_settings).
      const maxSize = this.settings ? (await this.settings.limits(manager, tenantId)).softwarePackageMaxBytes : undefined;
      if (!this.artifacts || !(await softwarePackageAvailable(this.artifacts, params.softwareId, agent.platform, maxSize))) {
        throw new CommandRefusedError(`No approved software package '${params.softwareId}' is available for ${agent.platform}.`);
      }
    }

    // Lane agentctl: guardrails decide last, before anything is signed or
    // an approval is spent. A refusal is a CommandRefusedError naming the rule.
    if (this.guard) {
      try {
        const extra = await this.guard.check(manager, { tenantId, deviceId, type, params, actor: input.actor });
        if (extra?.addParams) {
          Object.assign(params, extra.addParams);
          const again = validateAgentParams(type, params, agent.platform);
          if (again.length) throw new CommandRefusedError(`Invalid parameters for ${type}: ${again.join('; ')}.`);
        }
      } catch (err) {
        if (err instanceof GuardRefusedError) throw new CommandRefusedError(err.message);
        throw err;
      }
    } else if (params.guardOverride !== undefined) {
      throw new CommandRefusedError('guardOverride is added only by the agent-guard module.');
    }

    // SR-22: signed by THIS device's key. A command signed by the old key
    // during a rotation must expire before the agent stops accepting it.
    let deviceSigner;
    try {
      deviceSigner = await this.keys.signerForDevice(manager, tenantId, deviceId);
    } catch (err) {
      if (err instanceof DeviceKeyRefusedError) throw new CommandRefusedError(err.message);
      throw err;
    }
    const { signer, validUntil } = deviceSigner;
    const issuedAtSec = Math.floor(Date.now() / 1000);
    let effectiveLifetime = lifetime;
    if (validUntil) {
      effectiveLifetime = Math.min(lifetime, Math.floor(validUntil.getTime() / 1000) - issuedAtSec);
      if (effectiveLifetime < 1) {
        throw new CommandRefusedError(`Device ${deviceId}'s command key is being retired; nothing it can verify can be signed now.`);
      }
    }
    const id = randomUUID();
    const signed = await signCommand((b) => signer.sign(b), {
      id, type, deviceId, approvalRef, params, issuedAtSec, lifetimeSeconds: effectiveLifetime,
    });

    // Spend the approval before anything is written: a refusal here leaves
    // no command row behind even when the caller commits (the dispatcher
    // turns refusals into "not enforced" results).
    if (approval) {
      const used = returningRows(await manager.query(CONSUME_APPROVAL_SQL,
        [tenantId, approval.responseActionId, approvalRef, id, deviceId, type]));
      if (!used.length) {
        throw new CommandRefusedError(`The approval of response action ${approval.responseActionId} has already been used for a command; `
          + 'an approval authorises one command. Approve the action again.');
      }
    }

    const command = manager.create(AgentCommand, {
      id, tenantId, deviceId, type, params, approvalRef,
      responseActionId,
      issuedBy: input.actor,
      issuedAt: signed.issuedAt,
      expiresAt: signed.expiresAt,
      signature: signed.signature, status: 'queued', result: null, deliveredAt: null, deliveryCount: 0, finishedAt: null,
    });
    await manager.insert(AgentCommand, command);

    await this.audit.append(manager, {
      tenantId, actor: input.actor, action: 'agent.command_issued',
      targetType: 'agent_command', targetId: id,
      payload: {
        deviceId, type, params, approvalRef, responseActionId,
        expiresAt: command.expiresAt.toISOString(),
      },
    });
    this.wakeup.notify(tenantId, deviceId);
    this.logger.log(`issued ${type} ${id} for ${deviceId} (expires in ${effectiveLifetime}s)`);
    return command;
  }

  // ── Dispatcher path ─────────────────────────────────────────────────────

  /**
   * The `edr_delegate` execution path for an approved response action.
   *
   * Returns NULL when no SecurityIQ agent can take the action — no enrolled
   * agent, stale heartbeat, `respond` not healthy, or the type is not one the
   * agent performs — so the dispatcher keeps its existing honest fallback.
   * Returns a NOT-dispatched result when an agent could take it but issuing
   * failed (invalid parameters, no command key): that is a real refusal and
   * is reported as one, not silently re-routed.
   */
  async dispatchResponseAction(action: ResponseAction, dispatch?: DispatchContext): Promise<DispatchResult | null> {
    const type = action.actionType as ActionType;
    if (!AGENT_RESPONSE_ACTIONS.includes(type as AgentCommandType)) return null;
    if (ACTION_CATALOGUE[type]?.mode !== 'edr_delegate') return null;
    if (action.targetType !== 'endpoint' || !action.targetId) return null;

    const run = async (manager: EntityManager): Promise<DispatchResult | null> => {
      const deviceId = action.targetId;
      const agent = await manager.findOne(DeviceAgent, { where: { tenantId: action.tenantId, deviceId } });
      if (!agent) return null;
      const hb = await manager.findOne(AgentHeartbeat, { where: { tenantId: action.tenantId, deviceId } });
      const eligibility = responseEligibility({
        agentStatus: agent.status,
        heartbeatReceivedAt: hb?.receivedAt ?? null,
        modules: hb?.moduleHealth ?? null,
        supportedCommands: hb?.supportedCommands ?? null,
        commandType: type,
        now: new Date(),
        maxHeartbeatAgeMs: this.config.respondHeartbeatMaxAgeSeconds * 1000,
      });
      if (!eligibility.eligible) {
        this.logger.log(`action ${action.actionKey}: agent path not taken: ${eligibility.reason}`);
        return null;
      }

      // Decision 7: the caller that evaluated the gates names the approval.
      // An explicit reference must be a PASSED evaluation of THIS action; it
      // is never silently replaced by the inferred one. Without one (older
      // callers), fall back to inferring it from the latest batch.
      const approvalRef = dispatch?.approvalRef !== undefined
        ? await this.checkExplicitApproval(manager, action, dispatch.approvalRef)
        : await this.approvalRefFor(manager, action);
      if (!approvalRef) {
        return { dispatched: false, target: 'securityiq-agent', reference: null,
          detail: dispatch?.approvalRef !== undefined
            ? `Approval reference '${String(dispatch.approvalRef).slice(0, 64)}' is not a passed decision-gate evaluation of this action; the agent command was NOT issued.`
            : 'No passed decision-gate evaluation was found for this action; the agent command was NOT issued.' };
      }
      try {
        const command = await this.issue(manager, {
          tenantId: action.tenantId, deviceId, type,
          params: action.parameters ?? {}, approvalRef,
          responseActionId: action.id, actor: 'dispatcher',
        });
        return {
          dispatched: true, target: 'securityiq-agent', reference: command.id,
          detail: `Signed ${type} command ${command.id} queued for ${deviceId}; it expires at ${command.expiresAt.toISOString()}. Queued is not completed: the agent's result decides the outcome.`,
        };
      } catch (err) {
        if (err instanceof CommandRefusedError || err instanceof CommandKeyUnavailableError) {
          return { dispatched: false, target: 'securityiq-agent', reference: null,
            detail: `${err.message} The action is approved and recorded but has NOT been enforced.` };
        }
        throw err;
      }
    };

    return this.inActionTransaction(action, dispatch, run);
  }

  /**
   * Inside a request the dispatcher runs within ResponseService.execute's
   * transaction. Use that connection: the gate evaluations it just wrote are
   * not yet visible to any other. An explicitly passed manager wins.
   */
  private inActionTransaction<T>(
    action: ResponseAction, dispatch: DispatchContext | undefined, run: (m: EntityManager) => Promise<T>,
  ): Promise<T> {
    if (dispatch?.manager) return run(dispatch.manager);
    if (this.ctx.isBound && this.ctx.tenantId === action.tenantId) return run(this.ctx.manager);
    return this.dataSource.transaction(async (manager) => {
      await bindTenant(manager, action.tenantId);
      return run(manager);
    });
  }

  /**
   * The `agent_operation` execution path (INSTALL_SOFTWARE,
   * UNINSTALL_SOFTWARE, INSTALL_PATCHES, COLLECT_ARTEFACT) for a response
   * action whose decision gates passed. Mirrors dispatchResponseAction, but
   * there is no other system to fall back to, so it ALWAYS returns a result:
   * either a queued command or an honest "approved but NOT enforced".
   *
   * Issues through `issue`, so the gated-operation rules still apply there:
   * the approval must be a passed evaluation of a response action of this
   * type for this device with no failed gate in its batch, and a software
   * install needs a valid signed package for the device's platform.
   * The command row carries the response action id, so the agent's final
   * result (after `accepted`, decision 3) settles the action.
   */
  async dispatchGatedOperation(action: ResponseAction, dispatch?: DispatchContext): Promise<DispatchResult> {
    const type = action.actionType as ActionType;
    const notEnforced = (why: string): DispatchResult => ({
      dispatched: false, target: 'securityiq-agent', reference: null,
      detail: `${why} The action is approved and recorded but has NOT been enforced.`,
    });
    if (!AGENT_GATED_OPERATIONS.includes(type as AgentCommandType) || ACTION_CATALOGUE[type]?.mode !== 'agent_operation') {
      return notEnforced(`${String(action.actionType).slice(0, 64)} is not an agent operation; refusing to issue it.`);
    }
    // Defence in depth behind the gates: never at an automatic level, and
    // only with at least one recorded human approval.
    const level = String(action.automationLevel ?? '');
    if (level === 'pre_authorized' || level === 'automatic_low_impact') {
      return notEnforced(`${type} may not run at '${level}'; its ceiling is '${ACTION_CATALOGUE[type].maxAutomationLevel}'.`);
    }
    if (!Array.isArray(action.approvedBy) || action.approvedBy.length === 0) {
      return notEnforced(`${type} needs an explicit human approval, and this action has none.`);
    }
    if (action.targetType !== 'endpoint' || !action.targetId) {
      return notEnforced(`${type} targets one endpoint; this action targets '${String(action.targetType).slice(0, 32)}'.`);
    }

    // Only the parameters the agent declares, as the strings it signs.
    const declared = AGENT_COMMAND_CATALOGUE[type as AgentCommandType].params.map((p) => p.name);
    const raw = action.parameters ?? {};
    const extra = Object.keys(raw).filter((k) => !declared.includes(k));
    if (extra.length) return notEnforced(`Unexpected parameter(s) ${extra.slice(0, 5).join(', ')} for ${type}.`);
    const params: Record<string, unknown> = {};
    for (const name of declared) if (raw[name] !== undefined) params[name] = raw[name];

    const module = GATED_OPERATION_MODULE[type];
    const run = async (manager: EntityManager): Promise<DispatchResult> => {
      const deviceId = action.targetId;
      const agent = await manager.findOne(DeviceAgent, { where: { tenantId: action.tenantId, deviceId } });
      if (!agent) return notEnforced(`Device ${deviceId} has no enrolled SecurityIQ agent, and nothing else can perform ${type}.`);
      const hb = await manager.findOne(AgentHeartbeat, { where: { tenantId: action.tenantId, deviceId } });
      const eligibility = responseEligibility({
        agentStatus: agent.status,
        heartbeatReceivedAt: hb?.receivedAt ?? null,
        modules: hb?.moduleHealth ?? null,
        supportedCommands: hb?.supportedCommands ?? null,
        commandType: type,
        now: new Date(),
        maxHeartbeatAgeMs: this.config.respondHeartbeatMaxAgeSeconds * 1000,
        module,
      });
      if (!eligibility.eligible) {
        this.logger.log(`action ${action.actionKey}: ${type} not issued: ${eligibility.reason}`);
        return notEnforced(`The SecurityIQ agent cannot take ${type}: ${eligibility.reason}.`);
      }

      const approvalRef = dispatch?.approvalRef !== undefined
        ? await this.checkExplicitApproval(manager, action, dispatch.approvalRef)
        : await this.approvalRefFor(manager, action);
      if (!approvalRef) {
        return notEnforced(dispatch?.approvalRef !== undefined
          ? `Approval reference '${String(dispatch.approvalRef).slice(0, 64)}' is not a passed decision-gate evaluation of this action; the agent command was NOT issued.`
          : 'No passed decision-gate evaluation was found for this action; the agent command was NOT issued.');
      }
      try {
        const command = await this.issue(manager, {
          tenantId: action.tenantId, deviceId, type, params, approvalRef,
          responseActionId: action.id, actor: 'dispatcher',
        });
        return {
          dispatched: true, target: 'securityiq-agent', reference: command.id,
          detail: `Signed ${type} command ${command.id} queued for ${deviceId}; it expires at ${command.expiresAt.toISOString()}. Queued is not completed: the agent's final result decides the outcome.`,
        };
      } catch (err) {
        if (err instanceof CommandRefusedError || err instanceof CommandKeyUnavailableError) return notEnforced(err.message);
        throw err;
      }
    };
    return this.inActionTransaction(action, dispatch, run);
  }

  /** An explicit approval reference is valid only as a passed evaluation of this very action. */
  async checkExplicitApproval(manager: EntityManager, action: ResponseAction, ref: unknown): Promise<string | null> {
    if (typeof ref !== 'string' || !UUID_RE.test(ref)) return null;
    const rows = await manager.query(EXPLICIT_APPROVAL_SQL, [ref, action.tenantId, action.id]);
    return rows?.length ? ref : null;
  }

  /**
   * Fallback for callers that pass no reference (decision 7 keeps them
   * working): the decision_gate_evaluation id that approves this action, from the most
   * recent evaluation batch (one row per gate, same transaction timestamp),
   * every gate must have passed, and the id of the final gate is used.
   */
  async approvalRefFor(manager: EntityManager, action: ResponseAction): Promise<string | null> {
    const rows: Array<{ id: string; gate: string; passed: boolean }> = await manager.query(
      `SELECT id, gate, passed FROM decision_gate_evaluation
        WHERE tenant_id = $1 AND response_action_id = $2
          AND evaluated_at = (SELECT max(evaluated_at) FROM decision_gate_evaluation
                               WHERE tenant_id = $1 AND response_action_id = $2)`,
      [action.tenantId, action.id],
    );
    if (!rows?.length || rows.some((r) => !r.passed)) return null;
    const final = rows.find((r) => r.gate === FINAL_GATE) ?? [...rows].sort((a, b) => a.id.localeCompare(b.id))[0];
    return final.id;
  }

  /**
   * The approval of an approval-needing command (gated operations and
   * edr_delegate response actions; SR-02, SR-17). `ref` must be a PASSED
   * gate evaluation, within AGENT_APPROVAL_MAX_AGE_MINUTES, of a response
   * action whose type is this command type and whose target is this device,
   * and no gate of the same evaluation batch may have failed. Returns the
   * approved action and its parameters; issue() requires the command's
   * parameters to equal them and spends the approval.
   */
  async approvalFor(
    manager: EntityManager, tenantId: string, deviceId: string, type: string, ref: string,
  ): Promise<{ responseActionId: string; parameters: unknown } | null> {
    if (!UUID_RE.test(ref)) return null;
    const rows: Array<{ response_action_id: string; parameters: unknown }> = await manager.query(GATED_APPROVAL_SQL,
      [ref, tenantId, type, deviceId, this.approvalMaxAgeMinutes]);
    return rows?.length === 1 ? { responseActionId: rows[0].response_action_id, parameters: rows[0].parameters ?? {} } : null;
  }

  /** How recent an approval must be (AGENT_APPROVAL_MAX_AGE_MINUTES, default 60). */
  private get approvalMaxAgeMinutes(): number {
    return this.config.approvalMaxAgeMinutes ?? 60;
  }

  /**
   * Issue a gated operation (INSTALL_SOFTWARE, UNINSTALL_SOFTWARE,
   * INSTALL_PATCHES, COLLECT_ARTEFACT) with its decision-gate approval
   * reference. Decision 4: software install/uninstall need gate approval.
   * See docs/agent/proposals/control-plane-gated-operations.md for how the
   * response layer produces such approvals.
   */
  async issueGatedOperation(manager: EntityManager, input: IssueCommandInput): Promise<AgentCommand> {
    if (!AGENT_GATED_OPERATIONS.includes(input.type as AgentCommandType)) {
      throw new BadRequestException(
        `'${input.type}' is not a gated operation. Gated operations: ${AGENT_GATED_OPERATIONS.join(', ')}. `
        + 'Response actions go through the response layer and the dispatcher.',
      );
    }
    try {
      return await this.issue(manager, input);
    } catch (err) {
      if (err instanceof CommandRefusedError) throw new BadRequestException(err.message);
      if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
      throw err;
    }
  }

  /**
   * Reverse one earlier response action on its device: RELEASE_ISOLATION for
   * ISOLATE_ENDPOINT, UNBLOCK_HASH, UNBLOCK_PROCESS, RESTORE_FILE (rules in
   * wire/reversal.ts). Parameters come from the original; the approval
   * reference is the original's; the caller's reason is audited. Refusals
   * are HTTP errors (400/404/409, 503 without a command key).
   */
  async issueReversal(manager: EntityManager, input: {
    tenantId: string; deviceId: string; responseActionKey: string; reason: string; actor: string; lifetimeSeconds?: number;
  }): Promise<{ command: AgentCommand; originalActionId: string; originalCommandId: string }> {
    const reason = String(input.reason ?? '').trim().slice(0, 500);
    if (!reason) throw new BadRequestException('A reason is required to reverse a response action.');
    const key = String(input.responseActionKey ?? '').slice(0, 64);
    if (!key) throw new BadRequestException('response_action_key is required.');
    const action = await manager.findOne(ResponseAction, { where: { tenantId: input.tenantId, actionKey: key } });
    const original = action ? await manager.findOne(AgentCommand, {
      where: { tenantId: input.tenantId, responseActionId: action.id, type: action.actionType },
      order: { issuedAt: 'DESC' },
    }) : null;
    const plan = planReversal({
      deviceId: input.deviceId,
      action: action ? { actionType: action.actionType, targetType: action.targetType, targetId: action.targetId, mode: action.mode } : null,
      command: original ? {
        type: original.type, deviceId: original.deviceId, status: original.status, deliveredAt: original.deliveredAt,
        params: original.params as Record<string, unknown>, result: original.result as Record<string, any>, approvalRef: original.approvalRef,
      } : null,
    });
    if (plan.ok === false) {
      const refused = plan as { status: number; reason: string };
      if (refused.status === 404) throw new NotFoundException(refused.reason);
      if (refused.status === 409) throw new ConflictException(refused.reason);
      throw new BadRequestException(refused.reason);
    }
    const orig = original as AgentCommand;
    const supersedeKey = SUPERSEDED_BY_KEY[plan.originalType];
    if (supersedeKey !== undefined) {
      const value = supersedeKey ? String((orig.params as Record<string, unknown>)?.[supersedeKey] ?? '') : '';
      const [newer] = (await manager.query(NEWER_SAME_COMMAND_SQL,
        [input.tenantId, input.deviceId, plan.originalType, orig.id, supersedeKey, value])) ?? [];
      if (newer) {
        throw new ConflictException(`A newer ${plan.originalType} (command ${newer.id}) supersedes this one on the device; reverse that action instead.`);
      }
    }
    const [open] = (await manager.query(OPEN_OR_DONE_REVERSAL_SQL, [input.tenantId, input.deviceId, plan.type, orig.approvalRef])) ?? [];
    if (open) throw new ConflictException(`This action already has a ${plan.type} command (${open.id}, ${open.status}).`);

    // Same reachability rule as any response command: no fallback, a refusal.
    const hb = await manager.findOne(AgentHeartbeat, { where: { tenantId: input.tenantId, deviceId: input.deviceId } });
    const agent = await manager.findOne(DeviceAgent, { where: { tenantId: input.tenantId, deviceId: input.deviceId } });
    const eligibility = responseEligibility({
      agentStatus: agent?.status ?? 'none', heartbeatReceivedAt: hb?.receivedAt ?? null, modules: hb?.moduleHealth ?? null,
      supportedCommands: hb?.supportedCommands ?? null, commandType: plan.type, now: new Date(),
      maxHeartbeatAgeMs: this.config.respondHeartbeatMaxAgeSeconds * 1000,
    });
    if (!eligibility.eligible) throw new ConflictException(`The SecurityIQ agent cannot take ${plan.type} now: ${eligibility.reason}.`);

    let command: AgentCommand;
    try {
      command = await this.issue(manager, {
        tenantId: input.tenantId, deviceId: input.deviceId, type: plan.type, params: plan.params,
        approvalRef: orig.approvalRef, responseActionId: null, lifetimeSeconds: input.lifetimeSeconds, actor: input.actor,
      }, { reversal: true });
    } catch (err) {
      if (err instanceof CommandRefusedError) throw new BadRequestException(err.message);
      if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
      throw err;
    }
    await this.audit.append(manager, {
      tenantId: input.tenantId, actor: input.actor, action: 'agent.reversal_issued',
      targetType: 'response_action', targetId: action!.actionKey,
      payload: { deviceId: input.deviceId, originalType: plan.originalType, originalCommandId: orig.id,
        reversalType: plan.type, reversalCommandId: command.id, params: plan.params, reason },
    });
    return { command, originalActionId: action!.id, originalCommandId: orig.id };
  }

  /**
   * Decision 10 + 11: restore a file the agent quarantined AUTOMATICALLY.
   * There is no response action to reverse, so the item must be one the
   * device itself reported (agent_auto_quarantine, outcome quarantined, this
   * tenant and device); the parameter is the quarantine id it reported,
   * never caller input beyond picking the item. Like a reversal: one person
   * with response:execute and a written reason (decision 11), audited
   * (`agent.auto_quarantine_restore_issued`), the same reachability rule as
   * any response command, and at most one RESTORE_FILE per item open or
   * succeeded (whichever route issued it). The command's approval reference
   * is the agent_auto_quarantine row id: what authorised the change being
   * undone was the signed policy, recorded by that row.
   */
  async issueAutoQuarantineRestore(manager: EntityManager, input: {
    tenantId: string; deviceId: string; quarantineId: string; reason: string; actor: string; lifetimeSeconds?: number;
  }): Promise<{ command: AgentCommand; item: Record<string, any> }> {
    const reason = String(input.reason ?? '').trim().slice(0, 500);
    if (!reason) throw new BadRequestException('A reason is required to restore a quarantined file.');
    const quarantineId = String(input.quarantineId ?? '');
    const [item] = (await manager.query(AUTO_QUARANTINE_ITEM_SQL, [input.tenantId, input.deviceId, quarantineId.slice(0, 128)])) ?? [];
    if (!item) throw new NotFoundException(`Device ${input.deviceId} has reported no automatic quarantine ${quarantineId.slice(0, 64)}.`);
    if (item.outcome !== 'quarantined' || !UUID_RE.test(String(item.id))) {
      throw new ConflictException('That automatic quarantine failed on the device; nothing was moved.');
    }
    const [open] = (await manager.query(OPEN_OR_DONE_RESTORE_SQL, [input.tenantId, input.deviceId, item.quarantine_id])) ?? [];
    if (open) throw new ConflictException(`This file already has a RESTORE_FILE command (${open.id}, ${open.status}).`);

    const hb = await manager.findOne(AgentHeartbeat, { where: { tenantId: input.tenantId, deviceId: input.deviceId } });
    const agent = await manager.findOne(DeviceAgent, { where: { tenantId: input.tenantId, deviceId: input.deviceId } });
    const eligibility = responseEligibility({
      agentStatus: agent?.status ?? 'none', heartbeatReceivedAt: hb?.receivedAt ?? null, modules: hb?.moduleHealth ?? null,
      supportedCommands: hb?.supportedCommands ?? null, commandType: 'RESTORE_FILE', now: new Date(),
      maxHeartbeatAgeMs: this.config.respondHeartbeatMaxAgeSeconds * 1000,
    });
    if (!eligibility.eligible) throw new ConflictException(`The SecurityIQ agent cannot take RESTORE_FILE now: ${eligibility.reason}.`);

    let command: AgentCommand;
    try {
      command = await this.issue(manager, {
        tenantId: input.tenantId, deviceId: input.deviceId, type: 'RESTORE_FILE', params: { quarantineId: item.quarantine_id },
        approvalRef: String(item.id), responseActionId: null, lifetimeSeconds: input.lifetimeSeconds, actor: input.actor,
      }, { reversal: true });
    } catch (err) {
      if (err instanceof CommandRefusedError) throw new BadRequestException(err.message);
      if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
      throw err;
    }
    await this.audit.append(manager, {
      tenantId: input.tenantId, actor: input.actor, action: 'agent.auto_quarantine_restore_issued',
      targetType: 'agent_auto_quarantine', targetId: String(item.id),
      payload: { deviceId: input.deviceId, quarantineId: item.quarantine_id, eventKey: item.event_key,
        filePath: item.file_path, sha256: item.file_hash, detection: item.detection, commandId: command.id, reason },
    });
    return { command, item };
  }

  // ── Delivery ───────────────────────────────────────────────────────────

  /** Take the commands due for this device and mark them delivered. */
  async takeDeliverable(manager: EntityManager, device: AgentDeviceContext, now = new Date()): Promise<AgentCommand[]> {
    await this.expireDue(manager, device.tenantId, device.deviceId);
    await this.failOverdueAccepted(manager, device.tenantId, device.deviceId);
    const candidates = await manager.createQueryBuilder(AgentCommand, 'c')
      .where('c.tenantId = :tenantId', { tenantId: device.tenantId })
      .andWhere('c.deviceId = :deviceId', { deviceId: device.deviceId })
      .andWhere('c.status IN (:...open)', { open: OPEN_STATUSES })
      .andWhere('c.expiresAt > :now', { now })
      .orderBy('c.issuedAt', 'ASC')
      .limit(25)
      .setLock('pessimistic_write')
      .setOnLocked('skip_locked')
      .getMany();
    const due = candidates.filter((c) => isDeliverable({ status: c.status, expiresAt: c.expiresAt, deliveredAt: c.deliveredAt }, now));
    for (const c of due) {
      c.status = 'delivered';
      c.deliveredAt = now;
      c.deliveryCount = (c.deliveryCount ?? 0) + 1;
      await manager.update(AgentCommand, { id: c.id, tenantId: c.tenantId }, {
        status: 'delivered', deliveredAt: now, deliveryCount: c.deliveryCount,
      });
    }
    return due;
  }

  /**
   * Mark open commands past expires_at as expired — they are never sent
   * again. A response action waiting on one is failed with that reason.
   */
  async expireDue(manager: EntityManager, tenantId: string, deviceId?: string): Promise<number> {
    const params: unknown[] = [tenantId];
    let deviceClause = '';
    if (deviceId) {
      params.push(deviceId);
      deviceClause = 'AND device_id = $2';
    }
    const expired = returningRows<{ id: string; type: string; device_id: string; response_action_id: string | null }>(
      await manager.query(
        `UPDATE agent_command SET status = 'expired', finished_at = now(), updated_at = now()
          WHERE tenant_id = $1 ${deviceClause} AND status IN ('queued','delivered') AND expires_at <= now()
          RETURNING id, type, device_id, response_action_id`,
        params,
      ),
    );
    for (const row of expired) {
      await this.audit.append(manager, {
        tenantId, actor: 'system', action: 'agent.command_expired',
        targetType: 'agent_command', targetId: row.id,
        payload: { deviceId: row.device_id, type: row.type, responseActionId: row.response_action_id },
      });
      if (row.response_action_id) {
        await this.settleResponseAction(manager, tenantId, row.response_action_id, row.id, 'expired',
          'The agent did not acknowledge the command before it expired. The action did NOT take effect.');
      }
    }
    return expired.length;
  }

  /**
   * Decision 3: an `accepted` command with no final result by its
   * final_deadline_at (24 h after issue for patch/software, else its normal
   * expiry) is failed with "no final result before deadline", audited, and a
   * response action waiting on it is failed too. A final result arriving
   * later is ignored and audited by recordResult.
   */
  async failOverdueAccepted(manager: EntityManager, tenantId: string, deviceId?: string): Promise<number> {
    const params: unknown[] = deviceId ? [tenantId, NO_FINAL_RESULT_DETAIL, deviceId] : [tenantId, NO_FINAL_RESULT_DETAIL];
    const failed = returningRows<{ id: string; type: string; device_id: string; response_action_id: string | null; final_deadline_at: Date }>(
      await manager.query(
        failOverdueAcceptedSql(!!deviceId),
        params,
      ),
    );
    for (const row of failed) {
      await this.audit.append(manager, {
        tenantId, actor: 'system', action: 'agent.command_deadline_passed',
        targetType: 'agent_command', targetId: row.id,
        payload: { deviceId: row.device_id, type: row.type, responseActionId: row.response_action_id,
          finalDeadlineAt: new Date(row.final_deadline_at).toISOString(), detail: NO_FINAL_RESULT_DETAIL },
      });
      if (row.response_action_id) {
        await this.settleResponseAction(manager, tenantId, row.response_action_id, row.id, 'failed',
          `${NO_FINAL_RESULT_DETAIL}: the agent accepted the command but never reported its outcome.`);
      }
    }
    return failed.length;
  }

  /**
   * After a device is revoked: close its unfinished commands now (queued and
   * delivered become expired, accepted becomes failed), audit each, and fail
   * the response actions waiting on them, so nothing shows as "executing"
   * for a device that can no longer answer. Runs in the revoke transaction.
   */
  async closeForRevokedDevice(manager: EntityManager, tenantId: string, deviceId: string): Promise<{ closed: number; responseActions: number }> {
    const detail = 'device revoked before the command finished';
    const rows = returningRows<{ id: string; type: string; status: string; response_action_id: string | null }>(
      await manager.query(CLOSE_REVOKED_DEVICE_COMMANDS_SQL, [tenantId, deviceId, detail]),
    );
    let responseActions = 0;
    for (const row of rows) {
      await this.audit.append(manager, {
        tenantId, actor: 'system', action: 'agent.command_closed_device_revoked',
        targetType: 'agent_command', targetId: row.id,
        payload: { deviceId, type: row.type, status: row.status, responseActionId: row.response_action_id },
      });
      if (row.response_action_id) {
        responseActions++;
        await this.settleResponseAction(manager, tenantId, row.response_action_id, row.id, row.status, detail,
          `Device ${deviceId} was revoked before the agent reported a result for command ${row.id} `
          + `(${row.status === 'failed' ? 'it had accepted the command' : 'not acknowledged'}). Whether the action took effect on the device is unknown.`);
      }
    }
    return { closed: rows.length, responseActions };
  }

  /** Every minute: expire due commands and fail overdue accepted ones, for every tenant (RLS forces the walk). */
  @Cron('0 * * * * *')
  async expireAllTenants(): Promise<void> {
    const tenants: Tenant[] = await this.dataSource.manager.find(Tenant);
    for (const tenant of tenants) {
      try {
        await this.dataSource.transaction(async (manager) => {
          await bindTenant(manager, tenant.id);
          await this.expireDue(manager, tenant.id);
          await this.failOverdueAccepted(manager, tenant.id);
        });
      } catch (err) {
        this.logger.error(`expiry sweep for tenant ${tenant.id} failed: ${err}`);
      }
    }
  }

  // ── Results ────────────────────────────────────────────────────────────

  /**
   * Record one CommandResult from the device that received the command.
   * Idempotent: a duplicate result for a finished command is ignored.
   */
  async recordResult(manager: EntityManager, device: AgentDeviceContext, raw: any): Promise<'applied' | 'ignored'> {
    const id = typeof raw?.command_id === 'string' ? raw.command_id : '';
    if (!UUID_RE.test(id)) return 'ignored';
    const command = await manager.findOne(AgentCommand, { where: { id, tenantId: device.tenantId } });
    if (!command || command.deviceId !== device.deviceId) {
      this.logger.warn(`device ${device.deviceId} reported a result for command ${id} it was not sent`);
      return 'ignored';
    }
    const reported = normaliseResultStatus(raw.status);
    const detail = String(raw.detail ?? '').slice(0, MAX_DETAIL);
    const module = String(raw.module ?? '').slice(0, 64);
    const previous = command.status as AgentCommandStatus;
    const next = applyResult(previous, reported);
    if (!next) {
      await this.auditIgnoredResult(manager, device, command, reported, detail, module);
      return 'ignored';
    }

    const finished = typeof raw.finished_at === 'string' && !Number.isNaN(Date.parse(raw.finished_at))
      ? new Date(raw.finished_at) : new Date();
    let output: unknown = raw.output && typeof raw.output === 'object' ? raw.output : undefined;
    if (output !== undefined && Buffer.byteLength(JSON.stringify(output)) > MAX_OUTPUT_BYTES) output = { truncated: true };
    const result = {
      status: next, detail, module,
      finished_at: finished.toISOString(),
      ...(output !== undefined ? { output } : {}),
    };

    if (next === 'accepted') {
      // Decision 3: started, outcome later with the same command id. Not a
      // finish: no finished_at, and a waiting response action stays executing.
      const deadline = acceptedDeadline(command.type, new Date(command.issuedAt), new Date(command.expiresAt));
      const res = await manager.update(AgentCommand, { id, tenantId: device.tenantId, status: previous }, {
        status: 'accepted', result, acceptedAt: new Date(), finalDeadlineAt: deadline,
      });
      if (!res?.affected) return 'ignored'; // another result moved it first
      await this.audit.append(manager, {
        tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: 'agent.command_accepted',
        targetType: 'agent_command', targetId: id,
        payload: { type: command.type, previous, detail, module, finalDeadlineAt: deadline.toISOString(),
          responseActionId: command.responseActionId },
      });
      return 'applied';
    }

    // Conditional on the status read above, so two results racing for one
    // command cannot both apply.
    const res = await manager.update(AgentCommand, { id, tenantId: device.tenantId, status: previous }, {
      status: next, result, finishedAt: finished,
    });
    if (!res?.affected) return 'ignored';
    await this.audit.append(manager, {
      tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: 'agent.command_result',
      targetType: 'agent_command', targetId: id,
      payload: { type: command.type, previous, status: next, detail, module,
        responseActionId: command.responseActionId },
    });
    if (command.responseActionId) {
      await this.settleResponseAction(manager, device.tenantId, command.responseActionId, id, next, detail);
    }
    return 'applied';
  }

  /**
   * A result that does not move the command. Exact repeats of the stored
   * result (at-least-once delivery) are expected and not audited; anything
   * else for a finished command — above all a late final result after the
   * deadline sweep failed an accepted command — is audited, never applied.
   */
  private async auditIgnoredResult(
    manager: EntityManager, device: AgentDeviceContext, command: AgentCommand,
    reported: AgentCommandStatus | null, detail: string, module: string,
  ): Promise<void> {
    const status = command.status as AgentCommandStatus;
    const stored = (command.result ?? {}) as Record<string, unknown>;
    if (!reported || !TERMINAL_STATUSES.includes(status)) return; // e.g. a repeated `accepted` while running
    if (reported === status && stored.detail === detail) return; // exact repeat
    await this.audit.append(manager, {
      tenantId: device.tenantId, actor: `device:${device.deviceId}`, action: 'agent.command_result_ignored',
      targetType: 'agent_command', targetId: command.id,
      payload: { type: command.type, status, reported, detail, module,
        afterDeadline: stored.deadline === true, responseActionId: command.responseActionId },
    });
    this.logger.warn(`ignored late '${reported}' result for ${status} command ${command.id} from ${device.deviceId}`);
  }

  /**
   * Move the response action an agent command was issued for to completed or
   * failed, and keep the result as evidence either way. Only an action still
   * 'executing' moves: a human who already resolved it outranks the agent.
   * Verification status is deliberately left alone — "the agent says it did
   * it" is not "it is verified gone".
   */
  private async settleResponseAction(
    manager: EntityManager, tenantId: string, actionId: string, commandId: string, status: string, detail: string,
    outcomeDetail?: string,
  ): Promise<void> {
    const action = await manager.findOne(ResponseAction, { where: { id: actionId, tenantId } });
    if (!action || action.status !== 'executing') return;
    const succeeded = status === 'succeeded';
    action.status = succeeded ? 'completed' : 'failed';
    action.completedAt = new Date();
    action.failureReason = succeeded ? null : `agent ${status}: ${detail}`.slice(0, MAX_DETAIL);
    action.outcome = {
      ...(action.outcome ?? {}),
      agentCommandId: commandId,
      agentStatus: status,
      // SR-24: the device's own word, not independent confirmation.
      selfReported: true,
      verification: SELF_REPORTED_VERIFICATION,
      detail: outcomeDetail ?? (succeeded
        ? `The SecurityIQ agent reported command ${commandId} succeeded.`
        : `The SecurityIQ agent reported command ${commandId} as '${status}'. The action did NOT take effect. ${detail}`),
    };
    await manager.save(ResponseAction, action);
    // SR-24: stored as SELF-REPORTED evidence (agentResultEvidence): a
    // compromised host can report SUCCEEDED for an isolation it never applied.
    await manager.save(Evidence, manager.create(Evidence, agentResultEvidence(tenantId, action, commandId, status, succeeded, detail) as any));
    await this.audit.append(manager, {
      tenantId, actor: 'system', action: succeeded ? 'response.completed' : 'response.failed',
      targetType: 'response_action', targetId: action.actionKey,
      payload: { agentCommandId: commandId, agentStatus: status },
    });
  }

  // ── Operator views ─────────────────────────────────────────────────────

  async listForDevice(manager: EntityManager, tenantId: string, deviceId: string, limit = 100): Promise<AgentCommand[]> {
    return manager.find(AgentCommand, {
      where: { tenantId, deviceId }, order: { issuedAt: 'DESC' }, take: Math.min(Math.max(limit, 1), 500),
    });
  }

  /** Issue an operator command that needs no approval (REFRESH_POLICY, RUN_APPROVED_QUERY, SCAN_PATH). */
  async issueOperatorCommand(manager: EntityManager, input: IssueCommandInput): Promise<AgentCommand> {
    if (!isAgentCommandType(input.type)) throw new BadRequestException(`'${input.type}' is not in the agent command catalogue.`);
    if (AGENT_COMMAND_CATALOGUE[input.type].needsApproval) {
      throw new BadRequestException(
        `${input.type} needs decision-gate approval. Propose it as a response action; it is issued only after the eight gates pass.`,
      );
    }
    if (input.type === 'APPLY_CONFIG_BASELINE' || input.type === 'REVERT_CONFIG') {
      // Batch F3: configuration changes go through the Configuration API
      // (config:write, audited, assignment approval), never this route.
      throw new BadRequestException(`${input.type} is issued by the Configuration service (baselines, assignments, revert), not as an operator command.`);
    }
    try {
      return await this.issue(manager, input);
    } catch (err) {
      if (err instanceof CommandRefusedError) throw new BadRequestException(err.message);
      if (err instanceof CommandKeyUnavailableError) throw new ServiceUnavailableException(err.message);
      throw err;
    }
  }

  /** For tests and views: how many commands still wait on this device (incl. accepted, running ones)? */
  async openCount(manager: EntityManager, tenantId: string, deviceId: string): Promise<number> {
    return manager.count(AgentCommand, { where: { tenantId, deviceId, status: In(UNFINISHED_STATUSES) } });
  }
}

import {
  BadRequestException, Body, ConflictException, Controller, ForbiddenException, Get, HttpException, Inject,
  Logger, NotFoundException, Optional, Param, PayloadTooLargeException, Post, Query, Req, Res, ServiceUnavailableException,
} from '@nestjs/common';
import { pipeline } from 'node:stream/promises';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { AuditService } from '../../common/audit/audit.service';
import { Requires } from '../../common/auth/capabilities.guard';
import { can } from '../../common/auth/capabilities';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { AgentCertificate, AgentHeartbeat, DeviceAgent } from '../../entities';
import { AgentArtefactUploadService } from './agent-artefact-upload.service';
import { AgentCommandService, toWireCommand } from './agent-command.service';
import { AgentEnrolmentService } from './agent-enrolment.service';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from './agent-control.config';
import { AgentPolicyService } from './agent-policy.service';
import { AgentReadinessService } from './agent-readiness.service';
import { AgentTenantSettingsService } from './agent-tenant-settings.service';
import { AgentSoftwareCatalogService } from './agent-software-catalog.service';
import { AgentArtifactReleaseService } from './agent-artifact-release.service';
import { AgentKeyRotationService } from './agent-key-rotation.service';
import { AgentFleetService } from './agent-fleet.service';
import { DEVICE_KEY_STATE_SQL } from './wire/key-rotation-sql';
import { TARGETED_DEVICES_SQL } from './wire/policy-target';
import { AGENTCTL_ONLY_COMMANDS, ASSIST_ONLY_COMMANDS, ROLLOUT_ONLY_COMMANDS } from './wire/catalogue';
import { DEVICE_ISOLATION_SQL, isolationView } from './wire/isolation';
import { ArtifactStore, PublishError } from './artifacts/artifact-store';

/**
 * Operator endpoints for the agent control plane. Normal user principals,
 * normal capability checks; the tenancy interceptor binds the tenant, so
 * every query here goes through `ctx.manager`.
 *
 * Deliberately absent: any way to issue a response action (kill, quarantine,
 * isolate…) directly. Those go through the response layer, its eight decision
 * gates and the dispatcher — there is no shortcut around them here.
 */
@ApiTags('agent-control')
@Controller('api/v1/agent-control/admin')
export class AgentControlAdminController {
  private readonly logger = new Logger('agent-control-admin');

  constructor(
    private readonly ctx: TenantContext,
    private readonly enrolment: AgentEnrolmentService,
    private readonly commands: AgentCommandService,
    private readonly policies: AgentPolicyService,
    private readonly artifacts: ArtifactStore,
    private readonly audit: AuditService,
    @Inject(AGENT_CONTROL_CONFIG) private readonly config: AgentControlConfig,
    @Optional() private readonly uploads?: AgentArtefactUploadService,
    @Optional() private readonly settings?: AgentTenantSettingsService,
    @Optional() private readonly catalog?: AgentSoftwareCatalogService,
    @Optional() private readonly releases?: AgentArtifactReleaseService,
    @Optional() private readonly rotations?: AgentKeyRotationService,
    @Optional() private readonly readiness?: AgentReadinessService,
    @Optional() private readonly fleet?: AgentFleetService,
  ) {}

  // ── Pilot readiness ─────────────────────────────────────────────────────

  /**
   * Is the server configured completely and safely for the pilot? Checks the
   * configuration rules (command-key provider and device CA not the dev file
   * providers in production, mTLS proxy settings, approval max-age, no
   * dev-only flags), storage reachability, applied migrations and that this
   * tenant's command key and device CA work. `ready` is false while any
   * problem has severity `error`. Never shows secrets.
   * (docs/agent/DEPLOY-SERVER.md, "Readiness")
   */
  @Get('readiness')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Pilot readiness: configuration, storage, migrations, keys; returns the list of problems' })
  async getReadiness(@CurrentUser() p: Principal) {
    if (!this.readiness) throw new ServiceUnavailableException('The readiness check is not available.');
    return this.readiness.check(p.tenantId);
  }

  // ── Command-key rotation (SR-22) ─────────────────────────────────────────

  /**
   * Start a tenant-wide command-key rotation to a NEW key from the key
   * provider (a new EC-HSM key in Key Vault; a generated key with the dev
   * file provider). Body: optional `not_before_in_seconds` (60 s – 30 days;
   * default AGENT_KEY_ROTATION_LEAD_SECONDS, 1 h). Agents get a signed
   * `key_rotation` on their next poll, switch at not_before and accept the
   * old key for 24 h more; devices that never report the new key are then
   * flagged for re-enrolment and the old key is retired. One rotation at a
   * time (409). Needs `config:write` (key management is platform
   * configuration) AND `endpoint:agent_manage`; audited
   * (`agent.command_key_rotation_started`).
   */
  @Post('command-key/rotations')
  @Requires('config:write')
  @ApiOperation({ summary: 'Start a tenant-wide command-key rotation (SR-22); audited, one at a time' })
  async startKeyRotation(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    if (!can(p.capabilities, 'endpoint:agent_manage')) {
      throw new ForbiddenException("Rotating the agents' command key also requires the 'endpoint:agent_manage' capability.");
    }
    if (!this.rotations) throw new ServiceUnavailableException('Command-key rotation is not available.');
    return this.rotations.start(this.ctx.manager, p.tenantId, p.userId, body ?? {});
  }

  @Get('command-key/rotations')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Command-key rotations: the active one with device progress, and history' })
  async listKeyRotations(@CurrentUser() p: Principal, @Query('limit') limit?: string) {
    if (!this.rotations) throw new ServiceUnavailableException('Command-key rotation is not available.');
    return this.rotations.list(this.ctx.manager, p.tenantId, Number(limit ?? 20) || 20);
  }

  // ── Per-tenant limits (agent_tenant_settings) ───────────────────────────

  /**
   * The tenant's agent-control limits: its own values (null = server value),
   * the server-wide caps, and what is in force (the lower of the two).
   */
  @Get('tenant-settings')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Per-tenant agent limits: artefact upload size, software package size, upload retention' })
  async getTenantSettings(@CurrentUser() p: Principal) {
    if (!this.settings) throw new ServiceUnavailableException('Tenant settings are not available.');
    return this.settings.view(this.ctx.manager, p.tenantId);
  }

  /**
   * Lower one or more limits for this tenant: `max_artefact_upload_bytes`,
   * `max_software_package_bytes`, `upload_retention_days` (positive
   * integers; null restores the server value). A value above the server cap
   * is refused (400): a tenant can lower limits, never raise them. Audited
   * (`agent.tenant_settings_updated`) with the before and after values.
   */
  @Post('tenant-settings')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Lower per-tenant agent limits (never above the server caps); audited' })
  async setTenantSettings(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    if (!this.settings) throw new ServiceUnavailableException('Tenant settings are not available.');
    return this.settings.update(this.ctx.manager, p.tenantId, p.userId, body);
  }

  /**
   * Decision 9. Body: `kind` ('single_use' default | 'reusable'), `label`,
   * `device_group`, `max_devices` (reusable only), `expires_in_days`
   * (default 30, max 90; longer is refused) or the older `ttl_hours`.
   * The response carries the plaintext token, once.
   */
  @Post('enrolment-tokens')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Create an enrolment token, single-use or reusable (the token is shown once)' })
  createToken(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.enrolment.createToken(this.ctx.manager, p.tenantId, p.userId, body ?? {});
  }

  @Get('enrolment-tokens')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'List enrolment tokens (never the token or its hash)' })
  async listTokens(@CurrentUser() p: Principal, @Query('include_inactive') includeInactive?: string, @Query('limit') limit?: string) {
    return { items: await this.enrolment.listTokens(this.ctx.manager, p.tenantId, {
      includeInactive: includeInactive === 'true' || includeInactive === '1', limit: Number(limit ?? 200) || 200,
    }) };
  }

  @Get('enrolment-tokens/:id/uses')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Devices enrolled with a token (review after a leak)' })
  async tokenUses(@CurrentUser() p: Principal, @Param('id') id: string) {
    return { items: await this.enrolment.listTokenUses(this.ctx.manager, p.tenantId, id) };
  }

  @Post('enrolment-tokens/:id/revoke')
  @Requires('endpoint:agent_manage')
  async revokeToken(@CurrentUser() p: Principal, @Param('id') id: string) {
    await this.enrolment.revokeToken(this.ctx.manager, p.tenantId, p.userId, id);
    return { revoked: true };
  }

  @Get('devices/:deviceId')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Agent enrolment, latest heartbeat and certificates for one device' })
  async device(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string) {
    const m = this.ctx.manager;
    const agent = await m.findOne(DeviceAgent, { where: { tenantId: p.tenantId, deviceId } });
    if (!agent) throw new NotFoundException(`Device ${deviceId} has no enrolled agent.`);
    const heartbeat = await m.findOne(AgentHeartbeat, { where: { tenantId: p.tenantId, deviceId } });
    const certificates = await m.find(AgentCertificate, {
      where: { tenantId: p.tenantId, deviceId }, order: { createdAt: 'DESC' }, take: 20,
      select: ['id', 'status', 'serial', 'fingerprintSha256', 'notBefore', 'notAfter', 'revokedAt', 'revocationReason', 'createdAt'],
    });
    // The policy this device is meant to run: its group's, else the default.
    const latestPolicy = await this.policies.targetFor(m, p.tenantId, agent.deviceGroup ?? null);
    const [keyState] = (await m.query(DEVICE_KEY_STATE_SQL, [p.tenantId, deviceId])) ?? [];
    const [iso] = (await m.query(DEVICE_ISOLATION_SQL, [p.tenantId, deviceId])) ?? [];
    return {
      // From the heartbeat's isolation report, else the newest isolate /
      // release command (wire/isolation.ts).
      isolation: isolationView(iso),
      commandKey: keyState ? { reportedSha256: keyState.reported_sha256 ?? null, needsReenrolment: keyState.needs_reenrolment === true } : null,
      agent: { deviceId, hostname: agent.hostname, platform: agent.platform, agentVersion: agent.agentVersion,
        keyBackend: agent.keyBackend, status: agent.status, enrolledAt: agent.enrolledAt, lastHeartbeatAt: agent.lastHeartbeatAt,
        deviceGroup: agent.deviceGroup ?? null },
      heartbeat,
      certificates,
      policy: {
        latest: latestPolicy?.version ?? null, deviceGroup: latestPolicy?.deviceGroup ?? null,
        applied: heartbeat?.policyVersionApplied ?? null, errors: heartbeat?.policyErrors ?? null,
        // The agent refuses a lower version: a device that applied a higher
        // one (e.g. after moving group) keeps it until a newer policy exists.
        aheadOfTarget: !!(latestPolicy && heartbeat?.policyVersionApplied
          && /^\d{1,18}$/.test(heartbeat.policyVersionApplied)
          && BigInt(heartbeat.policyVersionApplied) > BigInt(latestPolicy.version)),
      },
    };
  }

  @Get('devices/:deviceId/commands')
  @Requires('endpoint:read')
  async listCommands(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Query('limit') limit?: string) {
    const rows = await this.commands.listForDevice(this.ctx.manager, p.tenantId, deviceId, Number(limit ?? 100) || 100);
    // The key POST devices/:deviceId/reversals takes (console-missing-apis.md §7).
    const keys = this.fleet ? await this.fleet.responseActionKeys(this.ctx.manager, p.tenantId, rows.map((c) => c.responseActionId)) : new Map<string, string>();
    return { items: rows.map((c) => ({ ...toWireCommand(c), status: c.status, result: c.result,
      issued_by: c.issuedBy, delivered_at: c.deliveredAt, delivery_count: c.deliveryCount,
      finished_at: c.finishedAt, accepted_at: c.acceptedAt ?? null, final_deadline_at: c.finalDeadlineAt ?? null,
      response_action_id: c.responseActionId, response_action_key: (c.responseActionId && keys.get(c.responseActionId)) ?? null })) };
  }

  @Post('devices/:deviceId/commands')
  @Requires('agent_command:issue')
  @ApiOperation({ summary: 'Issue a command that needs no approval (REFRESH_POLICY, RUN_APPROVED_QUERY, SCAN_PATH)' })
  async issueCommand(
    @CurrentUser() p: Principal, @Param('deviceId') deviceId: string,
    @Body() body: { type?: string; params?: Record<string, unknown>; lifetime_seconds?: number },
  ) {
    // Host firewall commands are issued only by a firewall rollout, which
    // requires a second person for more than one device (batch F2).
    if ((ROLLOUT_ONLY_COMMANDS as string[]).includes(String(body?.type ?? ''))) {
      throw new BadRequestException(`${String(body?.type)} is issued only by a Host Firewall rollout (POST firewall/rollouts).`);
    }
    // Remote assistance commands are issued only by the assist service,
    // which binds them to a session row, a technician and a relay (batch D2).
    if ((ASSIST_ONLY_COMMANDS as string[]).includes(String(body?.type ?? ''))) {
      throw new BadRequestException(`${String(body?.type)} is issued only by Remote Assistance (POST /api/v1/assist/sessions).`);
    }
    // Lane agentctl: safe mode, breaker resets, rollbacks and offline-code
    // verifiers are issued only by the agent-guard module (guardrails apply).
    if ((AGENTCTL_ONLY_COMMANDS as string[]).includes(String(body?.type ?? ''))) {
      throw new BadRequestException(`${String(body?.type)} is issued only by Agent control (api/v1/agent-guard).`);
    }
    const command = await this.commands.issueOperatorCommand(this.ctx.manager, {
      tenantId: p.tenantId, deviceId, type: String(body?.type ?? ''), params: body?.params ?? {},
      lifetimeSeconds: body?.lifetime_seconds, actor: p.userId,
    });
    return { ...toWireCommand(command), status: command.status };
  }

  /**
   * Gated operations (software install/uninstall, patches, artefact
   * collection): need `approval_ref`, a passed decision-gate evaluation
   * (within AGENT_APPROVAL_MAX_AGE_MINUTES) of a response action of the same
   * type for this device whose parameters are exactly `params`. The approval
   * is spent: one command per approved action (SR-02). Never a command line,
   * URL or script: parameters are catalogue ids only.
   */
  @Post('devices/:deviceId/gated-commands')
  // SR-02: the catalogue capability of these operations, not the low-risk
  // agent_command:issue. The approval must name exactly these params.
  @Requires('response:execute')
  @ApiOperation({ summary: 'Issue an approved gated operation (INSTALL_SOFTWARE, UNINSTALL_SOFTWARE, INSTALL_PATCHES, COLLECT_ARTEFACT)' })
  async issueGatedCommand(
    @CurrentUser() p: Principal, @Param('deviceId') deviceId: string,
    @Body() body: { type?: string; params?: Record<string, unknown>; approval_ref?: string; lifetime_seconds?: number },
  ) {
    const command = await this.commands.issueGatedOperation(this.ctx.manager, {
      tenantId: p.tenantId, deviceId, type: String(body?.type ?? ''), params: body?.params ?? {},
      approvalRef: typeof body?.approval_ref === 'string' ? body.approval_ref : '',
      lifetimeSeconds: body?.lifetime_seconds, actor: p.userId,
    });
    return { ...toWireCommand(command), status: command.status, response_action_id: command.responseActionId };
  }

  /**
   * Undo one earlier response action on this device: RELEASE_ISOLATION for
   * an ISOLATE_ENDPOINT, UNBLOCK_HASH, UNBLOCK_PROCESS or RESTORE_FILE
   * (wire/reversal.ts). Body: `response_action_key` of the original action
   * (it must have reached this device through the agent) and a `reason`.
   * Parameters are taken from the original, never from the body. Needs
   * `response:execute`, like the original; audited
   * (`agent.reversal_issued`). The agent's result is on the command
   * (GET devices/:deviceId/commands).
   */
  @Post('devices/:deviceId/reversals')
  @Requires('response:execute')
  @ApiOperation({ summary: 'Reverse an earlier response action (e.g. release isolation); parameters from the original; audited' })
  async reverseAction(
    @CurrentUser() p: Principal, @Param('deviceId') deviceId: string,
    @Body() body: { response_action_key?: string; reason?: string; lifetime_seconds?: number },
  ) {
    const r = await this.commands.issueReversal(this.ctx.manager, {
      tenantId: p.tenantId, deviceId, responseActionKey: String(body?.response_action_key ?? ''),
      reason: String(body?.reason ?? ''), actor: p.userId, lifetimeSeconds: body?.lifetime_seconds,
    });
    return { ...toWireCommand(r.command), status: r.command.status, reverses: {
      response_action_key: String(body?.response_action_key ?? ''), command_id: r.originalCommandId } };
  }

  /**
   * SR-09: cut a device off (lost or compromised): agent revoked, every
   * certificate revoked, re-enrolment of its key refused with any token.
   */
  @Post('devices/:deviceId/revoke')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Revoke a device: refuse all its calls, revoke its certificates, refuse re-enrolment (audited)' })
  async revokeDevice(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Body() body: { reason?: string }) {
    const m = this.ctx.manager;
    const r = await this.enrolment.revokeDevice(m, p.tenantId, p.userId, deviceId, String(body?.reason ?? ''));
    // Nothing more can reach the device: close its open commands and fail
    // the response actions waiting on them now, not at the next sweep.
    const closed = await this.commands.closeForRevokedDevice(m, p.tenantId, deviceId);
    // Isolation as the agent last reported it, else from its newest
    // isolate / release command (agents that do not report it).
    const [row] = (await m.query(DEVICE_ISOLATION_SQL, [p.tenantId, deviceId])) ?? [];
    const isolation = isolationView(row);
    const isolated = isolation.isolated;
    const why = isolation.source === 'commands'
      ? 'The device is ISOLATED: its newest isolate or release command is a succeeded ISOLATE_ENDPOINT (this agent does not report isolation in its heartbeat). '
      : 'The device last reported itself ISOLATED. ';
    return {
      revoked: true, certificates_revoked: r.certificates,
      commands_closed: closed.closed, response_actions_failed: closed.responseActions,
      last_reported_isolated: isolated, isolation,
      ...(isolated ? { warning: why + 'A revoked device can no longer receive RELEASE_ISOLATION: '
        + 'it stays isolated (Windows: persistent WFP filters; Linux: the nftables table, re-applied at agent start) until a local '
        + 'administrator removes the isolation by hand or the machine is reimaged. '
        + 'Release isolation before revoking unless keeping it cut off is the intent.' } : {}),
    };
  }

  @Post('devices/:deviceId/certificates/:id/revoke')
  @Requires('endpoint:agent_manage')
  async revokeCertificate(
    @CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Param('id') id: string,
    @Body() body: { reason?: string },
  ) {
    await this.enrolment.revokeCertificate(this.ctx.manager, p.tenantId, p.userId, deviceId, id, String(body?.reason ?? ''));
    return { revoked: true };
  }

  /**
   * Publish the next signed policy version. Body: `sections` (keyed by
   * module name) and optional `device_group`: absent = the tenant default;
   * a group name = only devices enrolled with a token of that group, which
   * then receive their group's newest policy instead of the default.
   * `devices_targeted` counts the active devices that will receive it (0
   * usually means a mistyped group).
   */
  @Post('policies')
  @Requires('agent_policy:publish')
  @ApiOperation({ summary: 'Publish a new signed agent policy version for the tenant or one device group' })
  async publishPolicy(@CurrentUser() p: Principal, @Body() body: { sections?: unknown; device_group?: unknown }) {
    const policy = await this.policies.publish(this.ctx.manager, p.tenantId, p.userId, body?.sections, body?.device_group ?? null);
    const group = policy.deviceGroup ?? null;
    const [counted] = (await this.ctx.manager.query(TARGETED_DEVICES_SQL, [p.tenantId, group])) ?? [];
    return {
      version: String(policy.version), device_group: group, sections: Object.keys(policy.sections),
      devices_targeted: Number(counted?.n ?? 0),
    };
  }

  /**
   * Query: `device_group` ('' = all, '-' = tenant default only), `limit`
   * (1–200), `offset`. Items as before; `total`, `limit`, `offset` and
   * `next_offset` added for paging. Contents: GET policies/versions/:version.
   */
  @Get('policies')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Published agent policies, newest first (version, device group, section names); paged, by group' })
  async listPolicies(@CurrentUser() p: Principal, @Query() query: Record<string, unknown>) {
    if (this.fleet) return this.fleet.policyHistory(this.ctx.manager, p.tenantId, query ?? {});
    return { items: await this.policies.list(this.ctx.manager, p.tenantId, Number(query?.limit ?? 50) || 50) };
  }

  /**
   * Upload a software package (decision 4) as the raw request body
   * (`Content-Type: application/octet-stream`), streamed to the artefact
   * store: size and SHA-256 are computed while writing, never taken from the
   * uploader, and the manifest the agent verifies is generated from them.
   * Metadata comes as query parameters: `platform`, `arch` (amd64|arm64|any),
   * `format`, `product_name`, `product_version`, `product_publisher`,
   * `msi_product_code` (MSI). Capped by AGENT_SOFTWARE_PACKAGE_MAX_BYTES
   * (default 2 GB); a published id/platform/arch is immutable (409).
   *
   * The store is shared by every tenant, so only tenants listed in
   * AGENT_SOFTWARE_PUBLISH_TENANTS may upload (none by default). Installing
   * still needs an approved INSTALL_SOFTWARE per device.
   */
  @Post('software-packages/:softwareId')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Upload a software package (raw body, streamed); the signed manifest is generated from the computed SHA-256 and size' })
  async uploadSoftwarePackage(
    @CurrentUser() p: Principal, @Param('softwareId') softwareId: string, @Req() req: any,
    @Query('platform') platform?: string, @Query('arch') arch?: string, @Query('format') format?: string,
    @Query('product_name') productName?: string, @Query('product_version') productVersion?: string,
    @Query('product_publisher') productPublisher?: string, @Query('msi_product_code') msiProductCode?: string,
  ) {
    if (!this.config.softwarePublishTenants.includes(p.tenantId)) {
      throw new ForbiddenException('Software package upload is not enabled for this tenant (AGENT_SOFTWARE_PUBLISH_TENANTS).');
    }
    const type = String(req?.headers?.['content-type'] ?? '').split(';')[0].trim().toLowerCase();
    if (type !== 'application/octet-stream') throw new BadRequestException('Send the package as Content-Type: application/octet-stream.');
    const lengthHeader = req?.headers?.['content-length'];
    const declaredLength = lengthHeader === undefined ? undefined : Number(lengthHeader);
    if (declaredLength !== undefined && !Number.isSafeInteger(declaredLength)) throw new BadRequestException('Invalid Content-Length.');
    // The uploader tenant's max_software_package_bytes may lower the cap.
    const maxBytes = this.settings ? (await this.settings.limits(this.ctx.manager, p.tenantId)).softwarePackageMaxBytes : undefined;
    let published;
    try {
      published = await this.artifacts.publishSoftwarePackage({
        softwareId: String(softwareId ?? ''), platform: String(platform ?? ''), arch: arch || 'any', format: String(format ?? ''),
        product: { name: String(productName ?? ''), version: productVersion || undefined, publisher: productPublisher || undefined },
        msiProductCode: msiProductCode || undefined, body: req, declaredLength, maxBytes,
      });
    } catch (err) {
      if (err instanceof PublishError) {
        const cause = (err as { cause?: unknown }).cause;
        if (cause) this.logger.warn(`software package ${softwareId} upload by ${p.userId} failed: ${(cause as Error)?.message ?? cause}`);
        throw publishHttpError(err);
      }
      throw err;
    }
    const m = published.manifest;
    // SR-08: visible to this tenant's devices only (the store is shared).
    await this.catalog?.record(this.ctx.manager, p.tenantId, p.userId, published);
    await this.audit.append(this.ctx.manager, {
      tenantId: p.tenantId, actor: p.userId, action: 'agent.software_package.published',
      targetType: 'software_package', targetId: `${m.id}/${published.leaf}`,
      payload: { sha256: m.sha256, size: m.size, format: m.format, platform: m.platform, arch: m.arch ?? 'any', product: m.product },
    });
    return { software_id: m.id, platform: m.platform, arch: m.arch ?? 'any', sha256: m.sha256, size: m.size, manifest: m };
  }

  // ── Pushed artefact releases (SR-07) ────────────────────────────────────

  /**
   * Publish a release of a pushed artefact kind (agent binary, rule bundle,
   * YARA set, patch or query catalogue, hash set) as the raw request body
   * (`Content-Type: application/octet-stream`), with `platform` and `arch`
   * query parameters (default `any`). Size and SHA-256 are computed while
   * storing; the bytes go under this tenant's own prefix.
   *
   * The version must be dotted numeric (e.g. `2026.12.10.1`) and HIGHER than
   * every version of the kind this tenant published (409 otherwise; agents
   * refuse a downgrade). Further platform/arch builds of the current highest
   * version are accepted when they overlap no published build. Agents are
   * announced only arch-`any` builds (the wire carries no device arch).
   */
  @Post('artifacts/:kind/:version')
  @Requires('endpoint:agent_manage')
  @ApiOperation({ summary: 'Publish a pushed artefact release (raw body, streamed); versions must increase per tenant and kind' })
  async publishArtifact(
    @CurrentUser() p: Principal, @Param('kind') kind: string, @Param('version') version: string, @Req() req: any,
    @Query('platform') platform?: string, @Query('arch') arch?: string,
  ) {
    if (!this.releases) throw new ServiceUnavailableException('Artefact releases are not available.');
    const type = String(req?.headers?.['content-type'] ?? '').split(';')[0].trim().toLowerCase();
    if (type !== 'application/octet-stream') throw new BadRequestException('Send the artefact as Content-Type: application/octet-stream.');
    const lengthHeader = req?.headers?.['content-length'];
    const declaredLength = lengthHeader === undefined ? undefined : Number(lengthHeader);
    if (declaredLength !== undefined && !Number.isSafeInteger(declaredLength)) throw new BadRequestException('Invalid Content-Length.');
    try {
      const row = await this.releases.publish(this.ctx.manager, p.tenantId, p.userId, {
        kind: String(kind ?? ''), version: String(version ?? ''), platform: platform || 'any', arch: arch || 'any', body: req, declaredLength,
      });
      return { kind: row.kind, version: row.version, platform: row.platform, arch: row.arch, sha256: row.sha256, size: row.size };
    } catch (err) {
      if (err instanceof PublishError) {
        const cause = (err as { cause?: unknown }).cause;
        if (cause) this.logger.warn(`artefact ${kind} ${version} publish by ${p.userId} failed: ${(cause as Error)?.message ?? cause}`);
        throw publishHttpError(err);
      }
      throw err;
    }
  }

  // ── Artefacts uploaded by agents (WIRE.md "Artefact upload") ────────────

  @Get('devices/:deviceId/artefacts')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Artefact bundles uploaded by a device (metadata only; downloading needs response:execute)' })
  async listArtefacts(@CurrentUser() p: Principal, @Param('deviceId') deviceId: string, @Query('limit') limit?: string) {
    if (!this.uploads) throw new ServiceUnavailableException('Artefact uploads are not available.');
    return { items: await this.uploads.listForDevice(this.ctx.manager, p.tenantId, deviceId, Number(limit ?? 100) || 100) };
  }

  /**
   * Download a collected bundle by its `artefact_ref`. Forensic data, so
   * `response:execute`, like issuing the collection; tenant-scoped (RLS and
   * the query) and audited (`agent.artefact_downloaded`) before a byte is
   * sent. Streamed from storage with Content-Length and its SHA-256.
   */
  @Get('artefacts/:artefactId')
  @Requires('response:execute')
  @ApiOperation({ summary: 'Download an artefact bundle uploaded by an agent (streamed, audited)' })
  async downloadArtefact(@CurrentUser() p: Principal, @Param('artefactId') artefactId: string, @Res() res: any) {
    if (!this.uploads) throw new ServiceUnavailableException('Artefact uploads are not available.');
    const found = await this.uploads.openForDownload(this.ctx.manager, p.tenantId, p.userId, String(artefactId ?? ''));
    if (!found) throw new NotFoundException('No such artefact (unknown, not complete, expired or deleted).');
    const { row, opened } = found;
    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Length', String(opened.size));
    res.setHeader('Content-Disposition', `attachment; filename="${row.commandId}.bundle"`);
    res.setHeader('X-SecurityIQ-Artefact-Sha256', row.sha256);
    res.setHeader('X-SecurityIQ-Artefact-Format', row.format ?? '');
    res.setHeader('Cache-Control', 'no-store');
    // Not awaited: the tenant transaction (and its audit record) commits when
    // this handler returns instead of staying open for the whole download.
    pipeline(opened.stream, res).catch((err) => {
      this.logger.warn(`artefact ${artefactId} download by ${p.userId} aborted: ${(err as Error)?.message ?? err}`);
    });
  }
}

function publishHttpError(err: PublishError): HttpException {
  switch (err.status) {
    case 409: return new ConflictException(err.message);
    case 413: return new PayloadTooLargeException(err.message);
    case 503: return new ServiceUnavailableException(err.message);
    case 400: return new BadRequestException(err.message);
    default: return new HttpException(err.message, err.status);
  }
}

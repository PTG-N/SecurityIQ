import { Controller, Get, Param } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { EndpointSecurityService } from './endpoint-security.service';
import { IncidentViewService } from './incident-view.service';
import { EdrResponseService } from './edr-response.service';
import { NATIVE_OS_CONTROLS } from './prevention-posture';

/**
 * Endpoint Security API (Phase 17).
 *
 * ── WHAT IS NOT HERE, AND WHY ────────────────────────────────────────────────
 * The brief listed `/security/detections`, `/security/incidents`,
 * `/security/events`, `/security/threat-hunts`, `/security/mitre`,
 * `/security/actions/isolate`, `/security/actions/quarantine`,
 * `/security/actions/kill-process` and `/security/hunt`. Most are NOT
 * implemented here, because implementing them would mean shipping a second
 * endpoint for a capability that already has one:
 *
 *   /security/detections   → GET /api/v1/detections            (exists)
 *   /security/events       → GET /api/v1/hunt?…                (exists)
 *   /security/hunt         → GET /api/v1/hunt                  (exists)
 *   /security/incidents    → GET /api/v1/alerts                (exists)
 *   /security/mitre        → GET /api/v1/detections/attack-matrix (exists)
 *   /security/actions/*    → POST /api/v1/response/actions     (exists, and is
 *                            the ONLY path through the eight decision gates)
 *
 * Duplicating the response endpoints would be the most dangerous of these: a
 * second isolate route is a second code path that must independently re-derive
 * gate evaluation, approval separation and audit. One of the two will
 * eventually drift, and it will be the one someone calls. Response stays where
 * it is; this controller only reports what the EDR layer could enforce.
 *
 * Routes are mounted under the existing `/api/v1/` prefix, guarded by the
 * existing capability guard, and use the existing Principal. No new auth.
 */
@ApiTags('endpoint-security')
@Controller('api/v1/endpoint-security')
export class EndpointSecurityController {
  constructor(
    private readonly endpointSecurity: EndpointSecurityService,
    private readonly incidents: IncidentViewService,
    private readonly edr: EdrResponseService,
  ) {}

  // ── Overview (Phase 5) ─────────────────────────────────────────────────────

  @Get('overview')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Endpoint security posture, detections, techniques and capability scores' })
  overview(@CurrentUser() principal: Principal) {
    return this.endpointSecurity.overview(principal);
  }

  @Get('agents')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'SecurityIQ agents by status (same records as Endpoint Management)' })
  agents(@CurrentUser() principal: Principal) {
    return this.endpointSecurity.agents(principal);
  }

  // ── Capability honesty (Phase 12) ──────────────────────────────────────────

  @Get('capability')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'EDR and next-gen AV capability scores, with the remaining gaps named' })
  capability() {
    return this.endpointSecurity.capability();
  }

  @Get('native-controls')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Native OS protections SecurityIQ monitors — it never disables them' })
  nativeControls() {
    return {
      items: NATIVE_OS_CONTROLS,
      note:
        'The SecurityIQ agent reports these controls through posture rules where a rule exists, and recommends enabling '
        + 'them. It never disables a native OS protection, and it does not reimplement kernel-level security. '
        + 'Controls marked "Not checked yet" have no posture rule today.',
    };
  }

  // ── Incident investigation (Phases 6, 7, 14) ───────────────────────────────

  @Get('detections/:detectionKey/context')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Full investigation context for one detection' })
  detectionContext(
    @CurrentUser() principal: Principal,
    @Param('detectionKey') detectionKey: string,
  ) {
    return this.incidents.detectionContext(principal, detectionKey);
  }

  @Get('endpoints/:deviceId/process-tree')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Process tree, with unavailable fields named rather than blanked' })
  processTree(@CurrentUser() principal: Principal, @Param('deviceId') deviceId: string) {
    return this.incidents.processTree(principal, deviceId);
  }

  // Live queries and evidence collection are agent commands (RUN_APPROVED_QUERY,
  // COLLECT_ARTEFACT) issued through Agent Fleet: POST
  // /api/v1/agent-control/admin/devices/:deviceId/commands, and the gated
  // response flow for COLLECT_ARTEFACT. There is no second path here.

  // ── Response capability reporting (Phase 13) ───────────────────────────────

  @Get('response-capability')
  @Requires('case:read')
  @ApiOperation({
    summary: 'Which response actions this deployment could actually enforce, before one is approved',
  })
  responseCapability() {
    return {
      ...this.edr.capabilityReport(),
      note:
        'Execution goes through POST /api/v1/response/actions and the eight decision gates, then a signed '
        + 'command to the device\'s SecurityIQ agent. This endpoint reports enforceability only; it executes nothing.',
    };
  }
}

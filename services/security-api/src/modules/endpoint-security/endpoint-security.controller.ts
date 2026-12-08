import { Body, Controller, Get, Param, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { APPROVED_QUERIES } from './approved-queries';
import { EndpointSecurityService } from './endpoint-security.service';
import { IncidentViewService } from './incident-view.service';
import { LiveQueryService } from './live-query.service';
import { MalwareService } from './malware.service';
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
    private readonly liveQuery: LiveQueryService,
    private readonly malware: MalwareService,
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
  @ApiOperation({ summary: 'Wazuh agent inventory joined to SecurityIQ endpoint identity' })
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
        'SecurityIQ reads and reports these controls and recommends enabling them. It never disables '
        + 'a native OS protection, and it does not attempt to reimplement kernel-level security.',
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

  // ── Live query and forensics (Phases 8, 9, 10) ─────────────────────────────

  @Get('queries')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'The closed approved-query catalogue, filtered to your capabilities' })
  queries(@CurrentUser() principal: Principal) {
    return {
      ...this.liveQuery.catalogue(principal),
      total: APPROVED_QUERIES.length,
      note:
        'Closed set. Callers pass a query KEY, never query text — there is no path from a request '
        + 'body to osquery SQL or Velociraptor VQL.',
    };
  }

  @Post('live-query')
  @Requires('endpoint:live_query')
  @ApiOperation({ summary: 'Run one approved query against one endpoint. Audited before execution.' })
  runQuery(
    @CurrentUser() principal: Principal,
    @Body() body: {
      deviceId: string; queryKey: string;
      parameters?: Record<string, unknown>; reason?: string; correlationId?: string;
    },
  ) {
    return this.liveQuery.run(principal, body);
  }

  @Get('live-query')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Recent query runs' })
  listRuns(
    @CurrentUser() principal: Principal,
    @Query('deviceId') deviceId?: string,
    @Query('limit') limit?: string,
  ) {
    return this.liveQuery.list(principal, deviceId, Number(limit) || 50);
  }

  @Get('live-query/:runKey')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'One query run and its rows' })
  getRun(@CurrentUser() principal: Principal, @Param('runKey') runKey: string) {
    return this.liveQuery.get(principal, runKey);
  }

  @Post('live-query/:runKey/refresh')
  @Requires('endpoint:live_query')
  @ApiOperation({ summary: 'Collect results for an asynchronous Velociraptor collection' })
  refreshRun(@CurrentUser() principal: Principal, @Param('runKey') runKey: string) {
    return this.liveQuery.refresh(principal, runKey);
  }

  // ── Malware (Phase 11) ─────────────────────────────────────────────────────

  @Get('malware')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Malware scan verdicts (open-source, signature-based)' })
  malwareList(
    @CurrentUser() principal: Principal,
    @Query('deviceId') deviceId?: string,
    @Query('verdict') verdict?: string,
    @Query('limit') limit?: string,
  ) {
    return this.malware.list(principal, { deviceId, verdict, limit: Number(limit) || 100 });
  }

  @Get('malware/status')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Scanner availability and positioning' })
  malwareStatus() {
    return this.malware.status();
  }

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
        'Execution still goes through POST /api/v1/response/actions and the eight decision gates. '
        + 'This endpoint reports enforceability only; it executes nothing.',
    };
  }
}

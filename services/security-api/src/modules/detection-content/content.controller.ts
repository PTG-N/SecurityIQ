import { Body, Controller, Get, HttpCode, Param, Post, Put, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { DetectionContentEngine } from './content-engine.service';
import { DetectionContentService } from './content.service';

/**
 * Detection content (decision 17, SME EDR-02 and NFR-11;
 * docs/agent/DETECTION-CONTENT.md 5.1). Request bodies are typed data and
 * validated in the service; nothing here accepts a rule, query or script text.
 */
@ApiTags('detection-content')
@Controller('api/v1/detection-content')
export class DetectionContentController {
  constructor(private readonly svc: DetectionContentService, private readonly engine: DetectionContentEngine) {}

  @Get('status') @Requires('behavior:read')
  @ApiOperation({ summary: 'Library, server engine and rule-set status' })
  status(@CurrentUser() p: Principal) { return this.svc.status(p, { lastRun: this.engine.lastRun, backend: this.engine.backend }); }

  @Get('rules') @Requires('behavior:read')
  @ApiOperation({ summary: 'Detection library with tenant lifecycle, test status, hits, FP rate and exceptions (filters technique, tactic, lifecycle, platform, test, q)' })
  rules(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.list(p, q); }

  @Get('rules/:id') @Requires('behavior:read')
  @ApiOperation({ summary: 'One rule: definition, test cases, shadow metrics, exceptions, requests, recent hits' })
  rule(@CurrentUser() p: Principal, @Param('id') id: string) { return this.svc.get(p, id); }

  @Get('rules/:id/shadow-metrics') @Requires('behavior:read')
  @ApiOperation({ summary: 'Shadow hits and false-positive rate from dispositions (30 days)' })
  shadow(@CurrentUser() p: Principal, @Param('id') id: string) { return this.svc.shadowMetrics(p, id); }

  @Post('rules/:id/lifecycle') @HttpCode(200) @Requires('rule:author')
  @ApiOperation({ summary: 'draft -> shadow, active -> shadow, -> deprecated; shadow -> active opens a request for a second detection engineer' })
  transition(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) { return this.svc.transition(p, id, body); }

  @Post('lifecycle/bulk') @HttpCode(200) @Requires('rule:author')
  @ApiOperation({ summary: 'The same lifecycle change for up to 500 rules' })
  bulk(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) { return this.svc.bulk(p, body); }

  @Get('lifecycle/requests') @Requires('behavior:read')
  requests(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.requests(p, q); }

  @Post('lifecycle/requests/:id/approve') @HttpCode(200) @Requires('rule:approve')
  @ApiOperation({ summary: 'Approve activation (not the requester; tests passing; shadow FP rate <= 5%)' })
  approve(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) { return this.svc.decide(p, id, true, body); }

  @Post('lifecycle/requests/:id/reject') @HttpCode(200) @Requires('rule:approve')
  reject(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) { return this.svc.decide(p, id, false, body); }

  @Get('exceptions') @Requires('behavior:read')
  exceptions(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.exceptions(p, q); }

  @Post('exceptions') @Requires('detection:tune')
  @ApiOperation({ summary: 'Typed exception for one rule (field, op, value), reason, expiry at most 90 days' })
  addException(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) { return this.svc.addException(p, body); }

  @Post('exceptions/:id/revoke') @HttpCode(200) @Requires('detection:tune')
  revokeException(@CurrentUser() p: Principal, @Param('id') id: string, @Body() body: Record<string, unknown>) { return this.svc.revokeException(p, id, body); }

  @Get('coverage') @Requires('behavior:read')
  @ApiOperation({ summary: 'ATT&CK coverage matrix: techniques with active and tested rules' })
  coverage(@CurrentUser() p: Principal) { return this.svc.coverage(p); }

  @Get('fp-review') @Requires('behavior:read')
  @ApiOperation({ summary: 'Weekly false-positive rate per rule from dispositions (NFR-11 target < 5%)' })
  fpReview(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.fpReview(p, q); }

  @Get('alerts') @Requires('behavior:read')
  @ApiOperation({ summary: 'Alerts of library rules with technique, severity, confidence, criticality and risk score' })
  alerts(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.alerts(p, q); }

  @Post('alerts/:alertId/disposition') @HttpCode(200) @Requires('case:write')
  dispositionAlert(@CurrentUser() p: Principal, @Param('alertId') id: string, @Body() body: Record<string, unknown>) { return this.svc.dispositionAlert(p, id, body); }

  @Get('hits') @Requires('behavior:read')
  @ApiOperation({ summary: 'Rule hits (shadow, raised, suppressed) from devices and the server engine' })
  hits(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.hits(p, q); }

  @Post('hits/:hitId/disposition') @HttpCode(200) @Requires('case:write')
  dispositionHit(@CurrentUser() p: Principal, @Param('hitId') id: string, @Body() body: Record<string, unknown>) { return this.svc.dispositionHit(p, id, body); }

  @Get('devices') @Requires('endpoint:read')
  @ApiOperation({ summary: 'Devices with asset criticality and the rule set they hold' })
  devices(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.devices(p, q); }

  @Put('devices/:deviceId/criticality') @Requires('endpoint:write')
  @ApiOperation({ summary: 'Set a device\'s asset criticality (high, medium, low), audited' })
  criticality(@CurrentUser() p: Principal, @Param('deviceId') id: string, @Body() body: Record<string, unknown>) { return this.svc.setCriticality(p, id, body); }

  @Get('ruleset') @Requires('behavior:read')
  ruleset(@CurrentUser() p: Principal) { return this.svc.rulesets(p); }

  @Post('ruleset/publish') @HttpCode(200) @Requires('rule:author')
  @ApiOperation({ summary: 'Publish the tenant rule set now (signed artefact ARTIFACT_KIND_DETECTION_RULES)' })
  publish(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) { return this.svc.publish(p, body); }

  @Get('simulations') @Requires('behavior:read')
  simulations(@CurrentUser() p: Principal, @Query() q: Record<string, unknown>) { return this.svc.simulations(p, q); }

  @Get('simulations/:id') @Requires('behavior:read')
  simulation(@CurrentUser() p: Principal, @Param('id') id: string) { return this.svc.simulation(p, id); }

  @Post('simulations') @Requires('detection:tune')
  @ApiOperation({ summary: 'Record an attack-simulation run; the server computes which expected rules fired' })
  addSimulation(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) { return this.svc.addSimulation(p, body); }
}

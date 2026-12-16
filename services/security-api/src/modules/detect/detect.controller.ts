import {
  Body, Controller, Delete, Get, HttpCode, Param, Post, Query, Req, Res, UseGuards,
} from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Public, Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { AgentEventsService } from '../agent-control/agent-events.service';
import { AgentDevice, AgentJsonBody, AgentRate, AgentRequestGuard } from '../agent-control/agent-request.guard';
import type { AgentDeviceContext } from '../agent-control/agent-tenancy';
import { MAX_BATCH_BYTES } from '../agent-control/wire/events';
import { AvService } from './av.service';
import { mustDevice } from './detect-common';
import { InvestigationService } from './investigation.service';
import { LiveQueryService } from './live-query.service';
import { ProtectionService } from './protection.service';
import { ResponseLifecycleService } from './response-lifecycle.service';
import { TelemetryProfileService } from './telemetry-profile.service';
import { UploadScanService } from './upload-scan.service';
import { AgentCommandService } from '../agent-control/agent-command.service';
import { BadRequestException } from '@nestjs/common';

/** Antivirus (neutral path of the replaced tool's routes) on the prevent module. */
@ApiTags('endpoint-security: antivirus')
@Controller('api/v1/endpoint-security/av')
export class AvController {
  constructor(private readonly ctx: TenantContext, private readonly av: AvService) {}

  @Get('overview')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Antivirus service health and coverage, from the agents\' prevent module' })
  overview(@CurrentUser() p: Principal) { return this.av.overview(this.ctx.manager, p.tenantId); }

  @Get('endpoints')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Per-endpoint antivirus status: installed, rule-set age, last scan' })
  endpoints(@CurrentUser() p: Principal) { return this.av.endpoints(this.ctx.manager, p.tenantId); }

  @Get('detections')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Antivirus detections and their remediation state' })
  detections(@CurrentUser() p: Principal, @Query() q: any) { return this.av.detections(this.ctx.manager, p.tenantId, q ?? {}); }

  @Get('scans')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'On-demand scan history' })
  scans(@CurrentUser() p: Principal, @Query() q: any) { return this.av.listScans(this.ctx.manager, p.tenantId, q ?? {}); }

  @Post('scans')
  @Requires('malware:scan')
  @ApiOperation({ summary: 'Queue a quick, full or custom (approved locations only) scan on an endpoint' })
  createScan(@CurrentUser() p: Principal, @Body() body: any) { return this.av.createScan(this.ctx.manager, p.tenantId, p.userId, body); }

  @Get('scans/:scanId')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'One scan: commands, per-root summaries and flagged files' })
  scan(@CurrentUser() p: Principal, @Param('scanId') id: string) { return this.av.scan(this.ctx.manager, p.tenantId, id); }

  @Post('scans/:scanId/cancel')
  @HttpCode(200)
  @Requires('malware:scan')
  @ApiOperation({ summary: 'Withdraw a scan that has not reached the agent yet' })
  cancel(@CurrentUser() p: Principal, @Param('scanId') id: string, @Body() body: any) {
    return this.av.cancelScan(this.ctx.manager, p.tenantId, p.userId, id, body);
  }

  @Post('status-checks')
  @Requires('agent_command:issue')
  @ApiOperation({ summary: 'Ask an endpoint\'s agent for a fresh status report (REFRESH_POLICY)' })
  statusCheck(@CurrentUser() p: Principal, @Body() body: any) { return this.av.statusCheck(this.ctx.manager, p.tenantId, p.userId, body); }

  @Get('locations')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'The approved scan-location list (custom scans choose from it)' })
  locations(@CurrentUser() p: Principal) { return this.av.locations(this.ctx.manager, p.tenantId).then((items) => ({ items })); }

  @Post('locations')
  @Requires('config:write')
  @ApiOperation({ summary: 'Add an approved scan location (absolute local path for one platform)' })
  addLocation(@CurrentUser() p: Principal, @Body() body: any) { return this.av.addLocation(this.ctx.manager, p.tenantId, p.userId, body); }

  @Delete('locations/:locationId')
  @Requires('config:write')
  removeLocation(@CurrentUser() p: Principal, @Param('locationId') id: string) {
    return this.av.removeLocation(this.ctx.manager, p.tenantId, p.userId, id);
  }
}

/** Malware scanning: verdicts, server-side upload scans and approved-directory scans. */
@ApiTags('endpoint-security: malware')
@Controller('api/v1/endpoint-security/malware')
export class MalwareController {
  constructor(private readonly ctx: TenantContext, private readonly av: AvService, private readonly uploads: UploadScanService) {}

  @Get()
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Malware scan verdicts: agent prevent results and server upload scans' })
  async verdicts(@CurrentUser() p: Principal, @Query() q: any) {
    const m = this.ctx.manager;
    const agent = await m.query(
      `SELECT event_key, device_id, hostname, occurred_at, severity, file_path, file_hash, rule_id, event_type,
              coalesce(raw_event ->> 'verdict', CASE WHEN event_type = 'detection' THEN 'malicious' END) AS verdict,
              raw_event ->> 'trigger' AS trigger
         FROM security_event WHERE tenant_id = $1 AND source = 'AGENT' AND event_type IN ('scan_result', 'detection')
          AND metadata -> 'agent' ->> 'module' = 'prevent' AND coalesce(raw_event ->> 'summary', 'false') <> 'true'
        ORDER BY occurred_at DESC LIMIT 200`, [p.tenantId]);
    const uploads = await this.uploads.list(m, p.tenantId, '20');
    return {
      agent: (agent ?? []).map((r: any) => ({ eventKey: r.event_key, deviceId: r.device_id, hostname: r.hostname, at: r.occurred_at,
        severity: r.severity, path: r.file_path, sha256: r.file_hash, rule: r.rule_id, verdict: r.verdict, trigger: r.trigger, type: r.event_type })),
      server: uploads.flatMap((u: any) => u.files.map((f: any) => ({ runKey: u.runKey, at: u.requestedAt, name: f.name, sha256: f.sha256,
        verdict: f.verdict, rule: f.findings?.[0]?.rule ?? null }))),
      dataState: (agent ?? []).length || uploads.length ? 'LIVE' : 'NO DATA',
    };
  }

  @Get('status')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Scanner availability: server file scanner and agent prevent modules' })
  status(@CurrentUser() p: Principal) { return this.uploads.status(this.ctx.manager, p.tenantId); }

  @Get('scan-config')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Approved scan locations and limits' })
  scanConfig(@CurrentUser() p: Principal) { return this.av.scanConfig(this.ctx.manager, p.tenantId); }

  @Get('scans')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Scan runs: server upload scans and approved-directory scans' })
  async scans(@CurrentUser() p: Principal, @Query() q: any) {
    const m = this.ctx.manager;
    const [server, device] = await Promise.all([
      this.uploads.list(m, p.tenantId, q?.limit),
      this.av.listScans(m, p.tenantId, { limit: q?.limit, source: 'malware' }),
    ]);
    const items = [
      ...server.map((s: any) => ({ runKey: s.runKey, origin: 'server_upload', status: s.status, requestedAt: s.requestedAt,
        requestedBy: s.requestedBy, summary: s.summary })),
      ...device.items.map((s: any) => ({ runKey: s.scanId, origin: 'device_directory', status: s.status, requestedAt: s.requestedAt,
        requestedBy: s.requestedBy, deviceId: s.deviceId, summary: s.totals })),
    ].sort((a, b) => new Date(b.requestedAt).getTime() - new Date(a.requestedAt).getTime());
    return { items, total: items.length };
  }

  @Post('scans')
  @Requires('malware:scan')
  @ApiOperation({ summary: 'Scan uploaded files on the server (SecurityIQ engine) or an approved directory on an endpoint' })
  scan(@CurrentUser() p: Principal, @Body() body: any) {
    const m = this.ctx.manager;
    if (Array.isArray(body?.files)) return this.uploads.scanUploads(m, p.tenantId, p.userId, body);
    if (body?.deviceId) {
      if (typeof body?.locationId !== 'string') throw new BadRequestException('locationId (an approved scan location) is required for a device scan.');
      return this.av.createScan(m, p.tenantId, p.userId, { deviceId: body.deviceId, kind: 'custom', locationIds: [body.locationId],
        reason: body.reason }, 'malware');
    }
    throw new BadRequestException('Send files (uploaded files scanned on the server) or deviceId and locationId (an approved directory).');
  }

  @Get('scans/:runKey')
  @Requires('behavior:read')
  async run(@CurrentUser() p: Principal, @Param('runKey') key: string) {
    const m = this.ctx.manager;
    if (String(key).startsWith('SCAN-')) return this.av.scan(m, p.tenantId, key);
    return this.uploads.get(m, p.tenantId, key);
  }
}

/** Protection overviews. */
@ApiTags('endpoint-security: protection')
@Controller('api/v1/endpoint-security')
export class ProtectionController {
  constructor(private readonly ctx: TenantContext, private readonly prot: ProtectionService) {}

  @Get('ngav')
  @Requires('behavior:read')
  ngav(@CurrentUser() p: Principal, @Query() q: any) { return this.prot.ngav(this.ctx.manager, p.tenantId, q ?? {}); }

  @Get('protection-status')
  @Requires('endpoint:read')
  protectionStatus(@CurrentUser() p: Principal) { return this.prot.protectionStatus(this.ctx.manager, p.tenantId); }

  @Get('ransomware')
  @Requires('behavior:read')
  ransomware(@CurrentUser() p: Principal, @Query() q: any) { return this.prot.ransomware(this.ctx.manager, p.tenantId, q ?? {}); }

  @Get('exploit-protection')
  @Requires('behavior:read')
  exploit(@CurrentUser() p: Principal, @Query() q: any) { return this.prot.exploitProtection(this.ctx.manager, p.tenantId, q ?? {}); }

  @Get('sensor-integrity')
  @Requires('endpoint:read')
  sensorIntegrity(@CurrentUser() p: Principal) { return this.prot.sensorIntegrity(this.ctx.manager, p.tenantId); }
}

/** Live query on the collect module's approved catalogue. */
@ApiTags('endpoint-security: live query')
@Controller('api/v1/endpoint-security')
export class LiveQueryController {
  constructor(private readonly ctx: TenantContext, private readonly lq: LiveQueryService) {}

  @Get('queries')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'The approved live-query catalogue (typed filters, no query language)' })
  queries() { return this.lq.catalogue(); }

  @Get('live-query')
  @Requires('endpoint:read')
  recent(@CurrentUser() p: Principal, @Query() q: any) { return this.lq.list(this.ctx.manager, p.tenantId, q ?? {}); }

  @Post('live-query')
  @Requires('endpoint:live_query')
  @ApiOperation({ summary: 'Run an approved query on an endpoint (RUN_APPROVED_QUERY)' })
  run(@CurrentUser() p: Principal, @Body() body: any) { return this.lq.run(this.ctx.manager, p.tenantId, p.userId, body); }

  @Get('live-query/:runKey')
  @Requires('endpoint:read')
  get(@CurrentUser() p: Principal, @Param('runKey') key: string) { return this.lq.get(this.ctx.manager, p.tenantId, key); }
}

/** Telemetry profiles (neutral path of the replaced tool's configuration routes). */
@ApiTags('telemetry-profiles')
@Controller('api/v1/telemetry-profiles')
export class TelemetryProfileController {
  constructor(private readonly ctx: TenantContext, private readonly tp: TelemetryProfileService) {}

  @Get('configs')
  @Requires('endpoint:read')
  list(@CurrentUser() p: Principal) { return this.tp.list(this.ctx.manager, p.tenantId); }

  @Post('configs')
  @Requires('agent_policy:publish')
  @ApiOperation({ summary: 'Publish a new telemetry profile version (typed, validated, signed)' })
  publish(@CurrentUser() p: Principal, @Body() body: any) { return this.tp.publish(this.ctx.manager, p.tenantId, p.userId, body); }

  @Get('configs/:version')
  @Requires('endpoint:read')
  get(@CurrentUser() p: Principal, @Param('version') v: string) { return this.tp.get(this.ctx.manager, p.tenantId, v); }

  @Post('configs/:version/activate')
  @HttpCode(200)
  @Requires('agent_policy:publish')
  @ApiOperation({ summary: 'Activate (or roll back to) a version for a device group: signed policy + REFRESH_POLICY' })
  activate(@CurrentUser() p: Principal, @Param('version') v: string, @Body() body: any) {
    return this.tp.activate(this.ctx.manager, p.tenantId, p.userId, v, body);
  }

  @Get('devices')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Fleet compliance and drift against the active profile' })
  devices(@CurrentUser() p: Principal) { return this.tp.devices(this.ctx.manager, p.tenantId); }
}

/** Device investigation and per-device views under /api/v1/endpoints/:deviceId. */
@ApiTags('endpoints: investigation')
@Controller('api/v1/endpoints/:deviceId')
export class InvestigationController {
  constructor(
    private readonly ctx: TenantContext,
    private readonly inv: InvestigationService,
    private readonly tp: TelemetryProfileService,
    private readonly commands: AgentCommandService,
    private readonly av: AvService,
  ) {}

  @Get('detections') @Requires('behavior:read')
  detections(@CurrentUser() p: Principal, @Param('deviceId') d: string, @Query() q: any) { return this.inv.detections(this.ctx.manager, p.tenantId, d, q); }

  @Get('events') @Requires('behavior:read')
  events(@CurrentUser() p: Principal, @Param('deviceId') d: string, @Query() q: any) { return this.inv.eventsView(this.ctx.manager, p.tenantId, d, q); }

  @Get('iocs') @Requires('behavior:read')
  iocs(@CurrentUser() p: Principal, @Param('deviceId') d: string, @Query() q: any) { return this.inv.iocs(this.ctx.manager, p.tenantId, d, q); }

  @Get('malware') @Requires('behavior:read')
  malware(@CurrentUser() p: Principal, @Param('deviceId') d: string, @Query() q: any) { return this.inv.malware(this.ctx.manager, p.tenantId, d, q); }

  @Get('mitre') @Requires('behavior:read')
  mitre(@CurrentUser() p: Principal, @Param('deviceId') d: string, @Query() q: any) { return this.inv.mitre(this.ctx.manager, p.tenantId, d, q); }

  @Get('network') @Requires('behavior:read')
  network(@CurrentUser() p: Principal, @Param('deviceId') d: string, @Query() q: any) { return this.inv.network(this.ctx.manager, p.tenantId, d, q); }

  @Get('persistence') @Requires('behavior:read')
  persistence(@CurrentUser() p: Principal, @Param('deviceId') d: string, @Query() q: any) { return this.inv.persistence(this.ctx.manager, p.tenantId, d, q); }

  @Get('processes') @Requires('behavior:read')
  processes(@CurrentUser() p: Principal, @Param('deviceId') d: string, @Query() q: any) { return this.inv.processes(this.ctx.manager, p.tenantId, d, q); }

  @Get('timeline') @Requires('behavior:read')
  timeline(@CurrentUser() p: Principal, @Param('deviceId') d: string, @Query() q: any) { return this.inv.timeline(this.ctx.manager, p.tenantId, d, q); }

  @Get('users') @Requires('behavior:read')
  users(@CurrentUser() p: Principal, @Param('deviceId') d: string, @Query() q: any) { return this.inv.users(this.ctx.manager, p.tenantId, d, q); }

  @Get('response-capabilities') @Requires('case:read')
  responseCapabilities(@CurrentUser() p: Principal, @Param('deviceId') d: string) { return this.inv.responseCapabilities(this.ctx.manager, p.tenantId, d); }

  @Get('coverage') @Requires('endpoint:read')
  coverage(@CurrentUser() p: Principal, @Param('deviceId') d: string) { return this.inv.coverage(this.ctx.manager, p.tenantId, d); }

  @Get('posture') @Requires('endpoint:read')
  posture(@CurrentUser() p: Principal, @Param('deviceId') d: string) { return this.inv.posture(this.ctx.manager, p.tenantId, d); }

  @Get('risk') @Requires('risk:read')
  risk(@CurrentUser() p: Principal, @Param('deviceId') d: string) { return this.inv.risk(this.ctx.manager, p.tenantId, d); }

  @Get('export')
  @Requires('endpoint:forensics')
  @ApiOperation({ summary: 'ZIP of the device\'s SecurityIQ events and evidence (size-limited, audited)' })
  async export(@CurrentUser() p: Principal, @Param('deviceId') d: string, @Query() q: any, @Res() res: any) {
    const out = await this.inv.export(this.ctx.manager, p.tenantId, p.userId, d, q);
    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Length', String(out.zip.length));
    res.setHeader('Content-Disposition', `attachment; filename="${out.name}"`);
    res.setHeader('X-SecurityIQ-Export-Events', String(out.manifest.events));
    res.setHeader('Cache-Control', 'no-store');
    res.end(out.zip);
  }

  // ── Telemetry profile on one device ────────────────────────────────────
  @Get('telemetry-profile') @Requires('endpoint:read')
  telemetryProfile(@CurrentUser() p: Principal, @Param('deviceId') d: string) { return this.tp.deviceState(this.ctx.manager, p.tenantId, d); }

  @Post('telemetry-profile/apply') @HttpCode(200) @Requires('agent_policy:publish')
  telemetryApply(@CurrentUser() p: Principal, @Param('deviceId') d: string, @Body() body: any) {
    return this.tp.applyOnDevice(this.ctx.manager, p.tenantId, p.userId, d, body);
  }

  @Post('telemetry-profile/check') @HttpCode(200) @Requires('agent_command:issue')
  telemetryCheck(@CurrentUser() p: Principal, @Param('deviceId') d: string) { return this.tp.check(this.ctx.manager, p.tenantId, p.userId, d); }

  // ── Agent jobs (read-only commands) ────────────────────────────────────
  @Get('agent-jobs') @Requires('endpoint:read')
  async jobs(@CurrentUser() p: Principal, @Param('deviceId') d: string, @Query('limit') limit?: string) {
    const dev = await mustDevice(this.ctx.manager, p.tenantId, d);
    const rows = await this.commands.listForDevice(this.ctx.manager, p.tenantId, dev.device_id, Number(limit ?? 100) || 100);
    return { deviceId: dev.device_id, items: rows.map((c) => ({ jobId: c.id, type: c.type, params: c.params, status: c.status,
      readOnly: READ_ONLY_JOBS.includes(c.type), issuedBy: c.issuedBy, issuedAt: c.issuedAt, deliveredAt: c.deliveredAt,
      finishedAt: c.finishedAt, detail: (c.result as any)?.detail ?? null, responseActionId: c.responseActionId })) };
  }

  @Post('agent-jobs') @Requires('agent_command:issue')
  @ApiOperation({ summary: 'Queue a read-only job: approved query, scan (scope or approved location), or status refresh' })
  async queueJob(@CurrentUser() p: Principal, @Param('deviceId') d: string, @Body() body: any) {
    const m = this.ctx.manager;
    const dev = await mustDevice(m, p.tenantId, d);
    const type = String(body?.type ?? '');
    if (!READ_ONLY_JOBS.includes(type)) {
      throw new BadRequestException(`Only read-only jobs are queued here: ${READ_ONLY_JOBS.join(', ')}. Changes go through the response flow.`);
    }
    if (type === 'SCAN_PATH' || type === 'SCAN_DEVICE') {
      const kind = type === 'SCAN_DEVICE' ? String(body?.params?.scope ?? '') : 'custom';
      return this.av.createScan(m, p.tenantId, p.userId, { deviceId: dev.device_id, kind,
        locationIds: type === 'SCAN_PATH' ? [String(body?.params?.locationId ?? '')] : undefined, reason: body?.reason ?? 'agent job' }, 'agent_job');
    }
    const params = type === 'RUN_APPROVED_QUERY' ? { queryId: String(body?.params?.queryId ?? '') } : {};
    const c = await this.commands.issueOperatorCommand(m, { tenantId: p.tenantId, deviceId: dev.device_id, type, params, actor: p.userId });
    return { jobId: c.id, type: c.type, params: c.params, status: c.status, expiresAt: c.expiresAt };
  }
}

export const READ_ONLY_JOBS = ['RUN_APPROVED_QUERY', 'SCAN_PATH', 'SCAN_DEVICE', 'REFRESH_POLICY'];

/** Response action lifecycle additions; the gates and approve/execute are unchanged. */
@ApiTags('response')
@Controller('api/v1/response/actions/:actionKey')
export class ResponseLifecycleController {
  constructor(private readonly ctx: TenantContext, private readonly rl: ResponseLifecycleService) {}

  @Post('reject') @HttpCode(200) @Requires('response:approve')
  @ApiOperation({ summary: 'Reject a proposed or approved action (not your own), with a reason' })
  reject(@CurrentUser() p: Principal, @Param('actionKey') k: string, @Body() body: any) { return this.rl.reject(this.ctx.manager, p, k, body); }

  @Post('cancel') @HttpCode(200) @Requires('response:execute')
  @ApiOperation({ summary: 'Cancel an action; an executing one only while its command has not reached the agent' })
  cancel(@CurrentUser() p: Principal, @Param('actionKey') k: string, @Body() body: any) { return this.rl.cancel(this.ctx.manager, p, k, body); }

  @Get('dispatch') @Requires('case:read')
  dispatch(@CurrentUser() p: Principal, @Param('actionKey') k: string) { return this.rl.dispatchState(this.ctx.manager, p.tenantId, k); }

  @Post('dispatch/resolve') @HttpCode(200) @Requires('response:approve')
  @ApiOperation({ summary: 'Record whether an action whose dispatch outcome is unknown took effect (second person, reason)' })
  resolve(@CurrentUser() p: Principal, @Param('actionKey') k: string, @Body() body: any) { return this.rl.resolveDispatch(this.ctx.manager, p, k, body); }
}

/**
 * POST /api/v1/agent/telemetry: the scoped name of the agent's telemetry
 * ingest. Same guard (enrolled device key, request signature, client
 * certificate, rate limit), same cap and same pipeline as
 * POST /api/v1/agent-control/events. Never unauthenticated.
 */
@ApiTags('agent-ingest')
@Public()
@Controller('api/v1/agent')
export class AgentTelemetryController {
  constructor(private readonly events: AgentEventsService) {}

  @Post('telemetry')
  @HttpCode(200)
  @UseGuards(AgentRequestGuard)
  @AgentRate('events')
  @AgentJsonBody(MAX_BATCH_BYTES)
  @ApiOperation({ summary: 'Agent telemetry batch (same authenticated pipeline as agent-control/events)' })
  upload(@AgentDevice() device: AgentDeviceContext, @Body() body: unknown, @Req() req: any) {
    const size = Buffer.isBuffer(req.rawBody) ? req.rawBody.length : Number(req.headers['content-length'] ?? 0);
    return this.events.upload(device, body, size);
  }
}

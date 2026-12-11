import { Body, Controller, Get, Headers, Param, Post, UseGuards } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Public } from '../../common/auth/capabilities.guard';
import { EnrolDto, ReportBatchDto } from './ingest.dto';
import { IngestService } from './ingest.service';
import { IngestV1ReportEnabledGuard } from './ingest-flags';

/**
 * The endpoint agent's only two endpoints.
 *
 * Marked @Public because agents authenticate with their own device identity
 * (enrolment token, then Ed25519 request signatures / mTLS) rather than with a
 * user token. The agent's service principal deliberately holds ONE capability —
 * it may write evidence and do nothing else.
 */
@ApiTags('agent-ingest')
@Controller('api/v1/agent')
export class IngestController {
  constructor(private readonly ingest: IngestService) {}

  @Public()
  @Post('enrol')
  @ApiOperation({ summary: 'Register a device agent and bind its public key' })
  enrol(@Body() dto: EnrolDto) {
    return this.ingest.enrol(dto);
  }

  @Public()
  @Get('status/:deviceId')
  @ApiOperation({ summary: "A device's own assessment, for `securityiq-agent status`" })
  status(
    @Param('deviceId') deviceId: string,
    @Headers('x-securityiq-signature') signature: string,
  ) {
    return this.ingest.deviceStatus(deviceId, signature, `/api/v1/agent/status/${deviceId}`);
  }

  /** SR-01: 410 Gone unless INGEST_V1_AGENT_REPORT_ENABLED=true (ingest-flags.ts). */
  @Public()
  @Post('report')
  @UseGuards(IngestV1ReportEnabledGuard)
  @ApiOperation({ summary: 'Accept a batch of posture snapshots and rule results (off unless INGEST_V1_AGENT_REPORT_ENABLED=true)' })
  report(@Body() dto: ReportBatchDto) {
    return this.ingest.ingestBatch(dto.device_id, dto.reports ?? []);
  }
}

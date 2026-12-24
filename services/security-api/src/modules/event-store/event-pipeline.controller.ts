import { Controller, Get, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { EventPipelineService } from './event-pipeline.service';

@ApiTags('event-pipeline')
@Controller('api/v1/event-pipeline')
export class EventPipelineController {
  constructor(private readonly svc: EventPipelineService, private readonly ctx: TenantContext) {}

  @Get('status')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Event pipeline: mode, queue depth and age, writer, latency (NFR-04) and lost events (EDR-01.3)' })
  status(@CurrentUser() p: Principal, @Query('days') days?: string) {
    const d = Math.min(90, Math.max(1, Math.floor(Number(days ?? 7)) || 7));
    return this.svc.status(this.ctx.manager, p.tenantId, d);
  }
}

import { Controller, Get, Param, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CorrelationService } from './correlation.service';

/**
 * Cross-vendor correlation (§26, §27, §30).
 *
 * Read-only, behind the existing analyst capability. No new capability was
 * added — §47 says reuse Security IQ RBAC, and correlation is investigation,
 * which `behavior:read` already gates.
 */
@ApiTags('correlation')
@Controller('api/v1/correlation')
export class CorrelationController {
  constructor(private readonly correlation: CorrelationService) {}

  @Get('device/:deviceId')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Every source\'s evidence for one device, in time order' })
  device(@Param('deviceId') deviceId: string, @Query('limit') limit?: string) {
    return this.correlation.correlateDevice(deviceId, Number(limit) || 100);
  }

  @Get('multi-source')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Devices corroborated by more than one source' })
  multiSource(@Query('minSources') minSources?: string) {
    return this.correlation.multiSourceDevices(Number(minSources) || 2);
  }
}

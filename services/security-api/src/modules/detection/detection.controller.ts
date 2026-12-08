import { Body, Controller, Get, Param, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { DetectionService } from './detection.service';
import { DETECTION_RULES } from './techniques';

@ApiTags('detections')
@Controller('api/v1/detections')
export class DetectionController {
  constructor(private readonly detections: DetectionService) {}

  @Get()
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Detections, newest first' })
  list(@CurrentUser() principal: Principal, @Query() query: any) {
    return this.detections.list(principal, query);
  }

  @Get('rules')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'The deterministic detection rule catalogue' })
  rules() {
    return {
      items: DETECTION_RULES.map((r) => ({
        ruleId: r.ruleId, version: r.version, name: r.name,
        technique: r.technique, severity: r.severity,
        mitreTechnique: r.mitreTechnique, mitreTactic: r.mitreTactic,
        status: r.status,
      })),
      note: 'Every rule is a pure function over observed facts. No model sits on the detection path.',
    };
  }

  @Get('attack-matrix')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'MITRE ATT&CK coverage across observed detections' })
  matrix(@CurrentUser() principal: Principal) {
    return this.detections.attackMatrix(principal);
  }

  @Get('process-tree/:deviceId')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Observed process tree for one endpoint' })
  tree(@CurrentUser() principal: Principal, @Param('deviceId') deviceId: string) {
    return this.detections.processTree(principal, deviceId);
  }

  @Post(':detectionKey/status')
  @Requires('detection:tune')
  @ApiOperation({ summary: 'Triage a detection' })
  status(
    @CurrentUser() principal: Principal,
    @Param('detectionKey') detectionKey: string,
    @Body() body: { status: string },
  ) {
    return this.detections.updateStatus(principal, detectionKey, body.status);
  }
}

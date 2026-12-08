import { Body, Controller, Post } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { ScoringService } from './scoring.service';

/**
 * Scoring is exposed so the models can be exercised directly — by the UI's
 * "what if" panel, by scenario projection, and by anyone who wants to check
 * the engine against the worked examples in the compendium.
 */
@ApiTags('scoring')
@Controller('api/v1/scoring')
export class ScoringController {
  constructor(private readonly scoring: ScoringService) {}

  @Post('identity-confidence')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'D1 · endpoint identity confidence (p.10)' })
  identity(@Body() body: any) {
    return this.scoring.identityConfidence(body);
  }

  @Post('behavioral-risk')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'D2 · behavioral risk (p.15)' })
  behavior(@Body() body: any) {
    return this.scoring.behavioralRisk(body);
  }

  @Post('agent-risk')
  @Requires('agent:read')
  @ApiOperation({ summary: 'D3 · AI agent risk (p.20)' })
  agent(@Body() body: any) {
    return this.scoring.agentRisk(body);
  }

  @Post('relationship-risk')
  @Requires('comms:read')
  @ApiOperation({ summary: 'D4 · relationship risk (p.25)' })
  relationship(@Body() body: any) {
    return this.scoring.relationshipRisk(body);
  }

  @Post('composite-risk')
  @Requires('risk:read')
  @ApiOperation({ summary: 'D5 · composite risk, confidence gate, control waterfall (p.30)' })
  composite(@Body() body: any) {
    const controls = (body.controls ?? []).map((c: any) => ({
      ...c, lastVerifiedAt: new Date(c.lastVerifiedAt),
    }));
    return this.scoring.compositeRisk({ ...body, controls });
  }
}

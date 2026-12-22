import { Module } from '@nestjs/common';
import { SocModule } from '../soc/soc.module';
import { TiController } from './ti.controller';
import { TiService } from './ti.service';

/**
 * Threat intelligence as a production capability (lane ti,
 * docs/agent/THREAT-INTEL.md): built-in feeds, curation, the signed
 * indicator set pushed to agents. Uses the soc lane's indicator store and
 * the @Global AgentControlModule's artefact releases.
 */
@Module({
  imports: [SocModule],
  controllers: [TiController],
  providers: [TiService],
  exports: [TiService],
})
export class ThreatIntelModule {}

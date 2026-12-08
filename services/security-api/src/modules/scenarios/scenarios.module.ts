import { Module } from '@nestjs/common';
import { AgentsModule } from '../agents/agents.module';
import { ConnectorsModule } from '../connectors/connectors.module';
import { ResponseModule } from '../response/response.module';
import { RiskModule } from '../risk/risk.module';
import { VulnerabilityModule } from '../vulnerability/vulnerability.module';
import { ScenariosController } from './scenarios.controller';
import { ScenariosService } from './scenarios.service';

/**
 * Scenarios reuse every existing service rather than reimplementing any of
 * them. If a scenario passes, the real code path passed.
 */
@Module({
  imports: [ConnectorsModule, VulnerabilityModule, ResponseModule, RiskModule, AgentsModule],
  controllers: [ScenariosController],
  providers: [ScenariosService],
  exports: [ScenariosService],
})
export class ScenariosModule {}

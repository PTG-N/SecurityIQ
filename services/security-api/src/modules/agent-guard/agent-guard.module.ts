/**
 * Lane agentctl: guardrails, fleet control and tamper alerts
 * (docs/agent/AGENT-CONTROL-GUARDRAILS.md); proven end to end by
 * deploy/local-pilot/ci/agentctl-e2e.mjs.
 */
import { Global, Module } from '@nestjs/common';
import { AlertsModule } from '../alerts/alerts.module';
import { AgentControlModule } from '../agent-control/agent-control.module';
import { AGENT_COMMAND_GUARD, AGENT_RELEASE_FILTER } from '../agent-control/wire/guard-hooks';
import { AgentGuardController } from './agent-guard.controller';
import { AgentGuardService } from './guard.service';
import { AgentRolloutService } from './rollout.service';
import { AgentTamperService } from './tamper.service';

/**
 * Lane agentctl: agent control and guardrails
 * (docs/agent/AGENT-CONTROL-GUARDRAILS.md). @Global so AgentCommandService
 * and AgentSessionService (agent-control) receive the command guard and the
 * release filter through their optional injection tokens without
 * agent-control importing this module.
 */
@Global()
@Module({
  imports: [AgentControlModule, AlertsModule],
  controllers: [AgentGuardController],
  providers: [
    AgentGuardService, AgentRolloutService, AgentTamperService,
    { provide: AGENT_COMMAND_GUARD, useExisting: AgentGuardService },
    { provide: AGENT_RELEASE_FILTER, useExisting: AgentRolloutService },
  ],
  exports: [AGENT_COMMAND_GUARD, AGENT_RELEASE_FILTER, AgentGuardService],
})
export class AgentGuardModule {}

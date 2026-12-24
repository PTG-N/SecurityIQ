import { MiddlewareConsumer, Module, NestModule } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { ScheduleModule } from '@nestjs/schedule';
import { TypeOrmModule } from '@nestjs/typeorm';
import appConfig from './config';
import * as entities from './entities';
import { HealthController } from './health.controller';
import { AuthModule } from './common/auth/auth.module';
import { PrincipalMiddleware } from './common/auth/principal.middleware';
import { CommonModule } from './common/common.module';
import { RequestIdMiddleware } from './common/request-id.middleware';
import { TenancyModule } from './common/tenancy/tenancy.module';
import { AdminModule } from './modules/admin/admin.module';
import { PerimeterModule } from './modules/perimeter/perimeter.module';
import { AgentGuardModule } from './modules/agent-guard/agent-guard.module';
import { AgentsModule } from './modules/agents/agents.module';
import { AgentControlModule } from './modules/agent-control/agent-control.module';
import { CoverageModule } from './modules/coverage/coverage.module';
import { DetectionModule } from './modules/detection/detection.module';
import { EndpointSecurityModule } from './modules/endpoint-security/endpoint-security.module';
import { EndpointManagementModule } from './modules/endpoint-management/endpoint-management.module';
import { PolicyEngineModule } from './modules/policy-engine/policy-engine.module';
import { DataSecurityModule } from './modules/data-security/data-security.module';
import { AiSecurityModule } from './modules/ai-security/ai-security.module';
import { VulnerabilityModule } from './modules/vulnerability/vulnerability.module';
import { NetworkScanModule } from './modules/network-scan/network-scan.module';
import { GraphProjectionModule } from './modules/graph-projection/graph-projection.module';
import { AlertsModule } from './modules/alerts/alerts.module';
import { HuntingModule } from './modules/hunting/hunting.module';
import { NotificationsModule } from './modules/notifications/notifications.module';
import { CorrelationModule } from './modules/correlation/correlation.module';
import { IdentityModule } from './modules/identity/identity.module';
import { IngestModule } from './modules/ingest/ingest.module';
import { ItOpsModule } from './modules/itops/itops.module';
import { ReportingModule } from './modules/reporting/reporting.module';
import { ResponseModule } from './modules/response/response.module';
import { RiskModule } from './modules/risk/risk.module';
import { RulesModule } from './modules/rules/rules.module';
import { ScoringModule } from './modules/scoring/scoring.module';
import { VulnIntelModule } from './modules/vuln-intel/vuln-intel.module';
import { DetectModule } from './modules/detect/detect.module';
import { SocModule } from './modules/soc/soc.module';
import { ThreatIntelModule } from './modules/threat-intel/threat-intel.module';
import { VulnMgmtModule } from './modules/vuln-mgmt/vuln-mgmt.module';
import { EventStoreModule } from './modules/event-store/event-store.module';
import { IdpModule } from './modules/idp/idp.module';
import { DetectionContentModule } from './modules/detection-content/detection-content.module';
import { IdentityPrincipalMiddleware } from './modules/idp/identity-principal.middleware';

@Module({
  imports: [
    ConfigModule.forRoot({ isGlobal: true, load: [appConfig], envFilePath: ['.env', '../../.env'] }),
    ScheduleModule.forRoot(),
    TypeOrmModule.forRootAsync({
      inject: [ConfigService],
      useFactory: (config: ConfigService) => ({
        type: 'postgres' as const,
        url: config.get<string>('app.databaseUrl'),
        entities: Object.values(entities).filter((e: any) => typeof e === 'function'),
        // Never true. The schema is owned by migrations, which also create the
        // non-owner role and force RLS — synchronize would silently undo that.
        synchronize: false,
        logging: ['query', 'error', 'warn'] as any,
      }),
    }),
    AuthModule,
    TenancyModule,
    CommonModule,
    ScoringModule,
    IngestModule,
    // Before every reader of agent events (docs/agent/EVENT-PIPELINE.md).
    EventStoreModule,
    AgentControlModule,
    // Before IdentityModule: its api/v1/endpoints/:deviceId would otherwise
    // take endpoints/config-baselines and endpoints/firewall-status (decision 15, itops).
    ItOpsModule,
    IdentityModule,
    AgentsModule,
    CoverageModule,
    DetectionModule,
    EndpointSecurityModule,
    EndpointManagementModule,
    PolicyEngineModule,
    DataSecurityModule,
    AiSecurityModule,
    VulnerabilityModule,
    NetworkScanModule,
    RiskModule,
    NotificationsModule,
    ResponseModule,
    // Decision 15, detect lane (modules/detect).
    DetectModule,
    RulesModule,
    GraphProjectionModule,
    AlertsModule,
    HuntingModule,
    CorrelationModule,
    VulnIntelModule,
    SocModule,
    ThreatIntelModule,
    VulnMgmtModule,
    ReportingModule,
    AdminModule,
    // Decision 15: perimeter and endpoint DLP (docs/agent/scope/netdata.md).
    PerimeterModule,
    // Lane agentctl: agent control and guardrails (docs/agent/AGENT-CONTROL-GUARDRAILS.md).
    AgentGuardModule,
    // Lane idp: identity-provider sign-in, sessions, API tokens (docs/agent/IDENTITY.md).
    IdpModule,
    DetectionContentModule,
  ],
  controllers: [HealthController],
})
export class AppModule implements NestModule {
  configure(consumer: MiddlewareConsumer) {
    consumer.apply(RequestIdMiddleware, PrincipalMiddleware, IdentityPrincipalMiddleware).forRoutes('*');
  }
}

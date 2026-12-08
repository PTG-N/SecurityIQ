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
import { AgentsModule } from './modules/agents/agents.module';
import { AgentControlModule } from './modules/agent-control/agent-control.module';
import { ConnectorsModule } from './modules/connectors/connectors.module';
import { DetectionModule } from './modules/detection/detection.module';
import { EndpointSecurityModule } from './modules/endpoint-security/endpoint-security.module';
import { EndpointManagementModule } from './modules/endpoint-management/endpoint-management.module';
import { PolicyEngineModule } from './modules/policy-engine/policy-engine.module';
import { DataSecurityModule } from './modules/data-security/data-security.module';
import { AiSecurityModule } from './modules/ai-security/ai-security.module';
import { VulnerabilityModule } from './modules/vulnerability/vulnerability.module';
import { ScenariosModule } from './modules/scenarios/scenarios.module';
import { GraphProjectionModule } from './modules/graph-projection/graph-projection.module';
import { AlertsModule } from './modules/alerts/alerts.module';
import { HuntingModule } from './modules/hunting/hunting.module';
import { NotificationsModule } from './modules/notifications/notifications.module';
import { CorrelationModule } from './modules/correlation/correlation.module';
import { IdentityModule } from './modules/identity/identity.module';
import { IngestModule } from './modules/ingest/ingest.module';
import { ReportingModule } from './modules/reporting/reporting.module';
import { ResponseModule } from './modules/response/response.module';
import { RiskModule } from './modules/risk/risk.module';
import { RulesModule } from './modules/rules/rules.module';
import { ScoringModule } from './modules/scoring/scoring.module';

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
        // Temporary GVM re-observation investigation: capture the exact
        // TypeORM UPDATE and its bound values for scan_report_id.
        logging: ['query', 'error', 'warn'] as any,
      }),
    }),
    AuthModule,
    TenancyModule,
    CommonModule,
    ScoringModule,
    IngestModule,
    AgentControlModule,
    IdentityModule,
    AgentsModule,
    ConnectorsModule,
    DetectionModule,
    EndpointSecurityModule,
    EndpointManagementModule,
    PolicyEngineModule,
    DataSecurityModule,
    AiSecurityModule,
    VulnerabilityModule,
    ScenariosModule,
    RiskModule,
    NotificationsModule,
    ResponseModule,
    RulesModule,
    GraphProjectionModule,
    AlertsModule,
    HuntingModule,
    CorrelationModule,
    ReportingModule,
    AdminModule,
  ],
  controllers: [HealthController],
})
export class AppModule implements NestModule {
  configure(consumer: MiddlewareConsumer) {
    consumer.apply(RequestIdMiddleware, PrincipalMiddleware).forRoutes('*');
  }
}

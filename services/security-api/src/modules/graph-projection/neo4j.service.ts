import { Injectable, Logger, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import neo4j, { Driver } from 'neo4j-driver';

@Injectable()
export class Neo4jService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('neo4j');
  private driver: Driver | null = null;
  private available = false;

  constructor(private readonly config: ConfigService) {}

  async onModuleInit() {
    if (!this.config.get<boolean>('app.neo4j.enabled')) {
      this.logger.log('graph projection disabled');
      return;
    }
    try {
      this.driver = neo4j.driver(
        this.config.get<string>('app.neo4j.uri'),
        neo4j.auth.basic(
          this.config.get<string>('app.neo4j.user'),
          this.config.get<string>('app.neo4j.password'),
        ),
      );
      await this.driver.verifyConnectivity();
      this.available = true;
      await this.ensureConstraints();
      this.logger.log('graph projection connected');
    } catch (err) {
      // The graph is DERIVED and rebuildable. Losing it degrades path queries;
      // it must never take the API down, so this is a warning, not a crash.
      this.available = false;
      this.logger.warn(`Neo4j unavailable, graph projection paused: ${err}`);
    }
  }

  async onModuleDestroy() {
    await this.driver?.close();
  }

  isAvailable(): boolean {
    return this.available;
  }

  async run(cypher: string, params: Record<string, unknown> = {}): Promise<any[]> {
    if (!this.driver || !this.available) return [];
    const session = this.driver.session();
    try {
      const result = await session.run(cypher, params);
      return result.records.map((r) => r.toObject());
    } finally {
      await session.close();
    }
  }

  private async ensureConstraints() {
    const constraints = [
      'CREATE CONSTRAINT endpoint_key IF NOT EXISTS FOR (n:Endpoint) REQUIRE (n.tenantId, n.deviceId) IS UNIQUE',
      'CREATE CONSTRAINT agent_key IF NOT EXISTS FOR (n:AIAgent) REQUIRE (n.tenantId, n.agentKey) IS UNIQUE',
      'CREATE CONSTRAINT control_key IF NOT EXISTS FOR (n:Control) REQUIRE (n.tenantId, n.ruleId) IS UNIQUE',
      'CREATE CONSTRAINT case_key IF NOT EXISTS FOR (n:RiskCase) REQUIRE (n.tenantId, n.caseKey) IS UNIQUE',
    ];
    for (const cypher of constraints) {
      try { await this.run(cypher); } catch (err) { this.logger.warn(`constraint: ${err}`); }
    }
  }
}

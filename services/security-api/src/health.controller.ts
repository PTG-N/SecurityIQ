import { Controller, Get } from '@nestjs/common';
import { ApiTags } from '@nestjs/swagger';
import { DataSource } from 'typeorm';
import { Public } from './common/auth/capabilities.guard';

@ApiTags('health')
@Controller()
export class HealthController {
  constructor(private readonly dataSource: DataSource) {}

  @Public()
  @Get('health')
  async health() {
    let database = 'down';
    let rlsForced: boolean | null = null;
    try {
      await this.dataSource.query('SELECT 1');
      database = 'up';
      // Surface whether RLS is actually forcing. A green health check that
      // hides decorative RLS is worse than no health check.
      const rows = await this.dataSource.query(
        `SELECT bool_and(relforcerowsecurity) AS forced
         FROM pg_class WHERE relname IN ('endpoint','risk_case','evidence')`,
      );
      rlsForced = rows?.[0]?.forced ?? null;
    } catch {
      /* reported as down */
    }
    return {
      status: database === 'up' ? 'ok' : 'degraded',
      database,
      rlsForced,
      version: '0.1.0',
      timestamp: new Date().toISOString(),
    };
  }
}

import { Injectable, Logger } from '@nestjs/common';
import { Cron } from '@nestjs/schedule';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, EntityManager } from 'typeorm';
import { Tenant } from '../../entities';
import { AlertsService } from '../alerts/alerts.service';
import { bindTenant } from '../agent-control/agent-tenancy';
import { AgentGuardService } from './guard.service';
import * as Q from './guard-sql';

const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);

const TITLES: Record<string, string> = {
  agent_killed: 'SecurityIQ agent was killed or crashed',
  service_stopped: 'SecurityIQ agent service stopped without a token',
  watchdog_stopped: 'SecurityIQ watchdog service was stopped',
  service_config_changed: 'SecurityIQ agent service configuration changed',
  unit_override: 'SecurityIQ agent unit overridden by a drop-in',
  binary_changed: 'SecurityIQ agent binary changed',
  config_changed: 'SecurityIQ agent configuration file changed',
  state_changed: 'SecurityIQ agent state folder changed',
  policy_rollback: 'SecurityIQ agent policy rolled back on the device',
  clock_backwards: 'Device clock moved backwards under the SecurityIQ agent',
  debugger_attached: 'Debugger attached to the SecurityIQ agent',
  uninstall_refused: 'SecurityIQ agent uninstall refused (no valid token)',
};

/**
 * Lane agentctl (AGENT-CONTROL-GUARDRAILS.md A.4): every minute, per tenant,
 *
 * - each new agent_tamper event becomes an alert (source AGENT, rule
 *   agentctl.tamper.<kind>, deduplicated by the event key);
 * - an active agent silent for longer than silence_alert_minutes whose last
 *   planned_stop does not cover now becomes a high alert
 *   (agentctl.silent_unexpected, one per silence episode). A planned stop is
 *   recorded, not alerted.
 */
@Injectable()
export class AgentTamperService {
  private readonly logger = new Logger('agent-tamper');

  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    private readonly alerts: AlertsService,
    private readonly guard: AgentGuardService,
  ) {}

  async alertsFor(m: EntityManager, t: string): Promise<{ tamper: number; silent: number; planned: number }> {
    let tamper = 0;
    for (const e of (await m.query(Q.RECENT_TAMPER_SQL, [t])) ?? []) {
      const kind = String(e.kind ?? 'unknown');
      await this.alerts.raiseFromSource(m, t, {
        source: 'AGENT', sourceEventId: `agentctl:${e.event_key}`, sourceRuleId: `agentctl.tamper.${kind}`,
        title: TITLES[kind] ?? `SecurityIQ agent tamper: ${kind}`,
        description: `The SecurityIQ agent on ${e.device_id} reported ${kind}. ${JSON.stringify(e.raw_event ?? {}).slice(0, 800)}`,
        severity: SEVERITIES.has(e.severity) ? e.severity : 'high', deviceId: e.device_id, occurredAt: new Date(e.occurred_at),
        mitreTechnique: 'T1562.001', mitreTactic: 'defense-evasion',
        metadata: { agentctl: true, kind, raw_event: e.raw_event },
      });
      tamper++;
    }
    const s = await this.guard.settingsOf(m, t);
    let silent = 0;
    let planned = 0;
    for (const d of (await m.query(Q.SILENT_AGENTS_SQL, [t, s.silence_alert_minutes])) ?? []) {
      const p = d.planned;
      const until = p?.until ? Date.parse(p.until) : NaN;
      if (p && Number.isFinite(until) && until > Date.now()) {
        planned++;
        continue;
      }
      const last = new Date(d.last_heartbeat_at);
      await this.alerts.raiseFromSource(m, t, {
        source: 'AGENT', sourceEventId: `agentctl:silent:${d.device_id}:${Math.floor(last.getTime() / 1000)}`, sourceRuleId: 'agentctl.silent_unexpected',
        title: 'SecurityIQ agent went silent unexpectedly',
        description: `No heartbeat from ${d.hostname ?? d.device_id} since ${last.toISOString()} and no uninstall or stop token covers it `
          + `(threshold ${s.silence_alert_minutes} min). A local administrator may have stopped or removed the agent.`,
        severity: 'high', deviceId: d.device_id, occurredAt: last, mitreTechnique: 'T1562.001', mitreTactic: 'defense-evasion',
        metadata: { agentctl: true, kind: 'silent_unexpected', last_heartbeat_at: last.toISOString() },
      });
      silent++;
    }
    return { tamper, silent, planned };
  }

  @Cron('45 * * * * *')
  async sweep(): Promise<void> {
    const tenants: Tenant[] = await this.dataSource.manager.find(Tenant);
    for (const tenant of tenants) {
      try {
        await this.dataSource.transaction(async (m) => {
          await bindTenant(m, tenant.id);
          await this.alertsFor(m, tenant.id);
        });
      } catch (err) {
        this.logger.warn(`tamper sweep for ${tenant.id}: ${(err as Error)?.message ?? err}`);
      }
    }
  }
}

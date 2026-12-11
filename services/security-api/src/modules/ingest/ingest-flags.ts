import { CanActivate, GoneException, Injectable } from '@nestjs/common';

/**
 * SR-01 (decision 12): the v1 posture endpoint `POST /api/v1/agent/report`
 * is unauthenticated, so it is switched off unless a deployment that still
 * runs the old agents turns it on with INGEST_V1_AGENT_REPORT_ENABLED=true.
 * Only `true` or `1` (any case, trimmed) turn it on; anything else, or no
 * value, leaves it off (fail closed).
 */
export function ingestV1AgentReportEnabled(env: Record<string, string | undefined> = process.env): boolean {
  const v = String(env.INGEST_V1_AGENT_REPORT_ENABLED ?? '').trim().toLowerCase();
  return v === 'true' || v === '1';
}

export const V1_AGENT_REPORT_GONE_MESSAGE =
  'POST /api/v1/agent/report is switched off (INGEST_V1_AGENT_REPORT_ENABLED=false). '
  + 'Agents report posture through the authenticated agent-control API: POST /api/v1/agent-control/posture.';

/**
 * Runs before the validation pipe, so a switched-off route answers 410 Gone
 * whatever the body (main.ts does not even parse it then: body-limits.ts).
 */
@Injectable()
export class IngestV1ReportEnabledGuard implements CanActivate {
  canActivate(): boolean {
    if (!ingestV1AgentReportEnabled()) {
      throw new GoneException({
        type: 'https://securityiq/errors/endpoint-gone', title: 'Gone', status: 410,
        detail: V1_AGENT_REPORT_GONE_MESSAGE,
      });
    }
    return true;
  }
}

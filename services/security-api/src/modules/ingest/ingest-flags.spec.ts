import { readFileSync } from 'fs';
import { join } from 'path';
import { IngestV1ReportEnabledGuard, V1_AGENT_REPORT_GONE_MESSAGE, ingestV1AgentReportEnabled } from './ingest-flags';
import { bodyPlanFor } from '../../body-limits';

describe('SR-01: INGEST_V1_AGENT_REPORT_ENABLED', () => {
  const saved = process.env.INGEST_V1_AGENT_REPORT_ENABLED;
  afterEach(() => {
    if (saved === undefined) delete process.env.INGEST_V1_AGENT_REPORT_ENABLED;
    else process.env.INGEST_V1_AGENT_REPORT_ENABLED = saved;
  });

  it('is off by default and for anything but true / 1 (fail closed)', () => {
    for (const v of [undefined, '', 'false', '0', 'no', 'yes', 'on', 'enabled', 'truee']) {
      expect(ingestV1AgentReportEnabled({ INGEST_V1_AGENT_REPORT_ENABLED: v })).toBe(false);
    }
    expect(ingestV1AgentReportEnabled({})).toBe(false);
  });

  it('is on for true or 1, any case, trimmed', () => {
    for (const v of ['true', 'TRUE', ' True ', '1']) expect(ingestV1AgentReportEnabled({ INGEST_V1_AGENT_REPORT_ENABLED: v })).toBe(true);
  });

  it('off (unset): POST /api/v1/agent/report answers 410 Gone pointing to agent-control, and its body is never parsed', () => {
    delete process.env.INGEST_V1_AGENT_REPORT_ENABLED;
    let err: any;
    try { new IngestV1ReportEnabledGuard().canActivate(); } catch (e) { err = e; }
    expect(err?.getStatus()).toBe(410);
    expect(err.getResponse()).toMatchObject({ status: 410, title: 'Gone', detail: V1_AGENT_REPORT_GONE_MESSAGE });
    expect(V1_AGENT_REPORT_GONE_MESSAGE).toContain('/api/v1/agent-control/posture');
    expect(bodyPlanFor('POST', '/api/v1/agent/report', { v1AgentReportEnabled: ingestV1AgentReportEnabled() })).toMatchObject({ parse: 'none' });
  });

  it('off (false): still 410', () => {
    process.env.INGEST_V1_AGENT_REPORT_ENABLED = 'false';
    // The guard throws a problem+json body, so the message is Nest's generic
    // "Gone Exception"; the pointer to agent-control is in the response body.
    let err: any;
    try { new IngestV1ReportEnabledGuard().canActivate(); } catch (e) { err = e; }
    expect(err?.getStatus()).toBe(410);
    expect(err.getResponse()).toMatchObject({ status: 410, detail: V1_AGENT_REPORT_GONE_MESSAGE });
  });

  it('on (true): the route runs as before, with a 5 MiB body limit', () => {
    process.env.INGEST_V1_AGENT_REPORT_ENABLED = 'true';
    expect(new IngestV1ReportEnabledGuard().canActivate()).toBe(true);
    expect(bodyPlanFor('POST', '/api/v1/agent/report', { v1AgentReportEnabled: ingestV1AgentReportEnabled() }))
      .toMatchObject({ parse: 'json', limitBytes: 5 * 1024 * 1024 });
  });

  it('the guard sits on the report route only (enrol and status are unchanged)', () => {
    const src = readFileSync(join(__dirname, 'ingest.controller.ts'), 'utf8');
    expect(src).toMatch(/@Post\('report'\)\s*\n\s*@UseGuards\(IngestV1ReportEnabledGuard\)/);
    expect((src.match(/IngestV1ReportEnabledGuard\)/g) ?? []).length).toBe(1);
  });
});

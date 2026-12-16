import { readFileSync } from 'fs';
import { join } from 'path';
import {
  AGENT_ENROL_LIMIT_BYTES, DEFAULT_JSON_LIMIT_BYTES, DEFAULT_URLENCODED_LIMIT_BYTES, POLICY_PUBLISH_LIMIT_BYTES,
  V1_AGENT_REPORT_LIMIT_BYTES, bodyLimitMiddleware, bodyPlanFor, largerLimitRoutes,
} from './body-limits';

const OFF = { v1AgentReportEnabled: false };
const ON = { v1AgentReportEnabled: true };

/**
 * Stand-ins for express.json / express.urlencoded with the behaviour that
 * matters here: they only read their own content type, refuse a body over
 * `limit` with a 413 error carrying `limit`, call `verify` with the bytes.
 */
function fakeFactories() {
  const built: Array<{ kind: string; limit: number; raw: boolean }> = [];
  const json = (opts: { limit: number; verify?: (req: any, res: unknown, buf: Buffer) => void }) => {
    built.push({ kind: 'json', limit: opts.limit, raw: !!opts.verify });
    return (req: any, res: any, next: (e?: unknown) => void) => {
      if (!/application\/json/.test(req.headers['content-type'] ?? '')) return next();
      const buf: Buffer = req._bytes;
      if (buf.length > opts.limit) return next(Object.assign(new Error('request entity too large'), { status: 413, limit: opts.limit }));
      opts.verify?.(req, res, buf);
      try { req.body = JSON.parse(buf.toString('utf8')); } catch { return next(Object.assign(new Error(`Unexpected token in ${buf}`), { status: 400 })); }
      req._consumed = true;
      next();
    };
  };
  const urlencoded = (opts: { limit: number; extended: boolean }) => {
    built.push({ kind: 'urlencoded', limit: opts.limit, raw: false });
    return (req: any, _res: any, next: (e?: unknown) => void) => {
      if (!/application\/x-www-form-urlencoded/.test(req.headers['content-type'] ?? '')) return next();
      if (req._bytes.length > opts.limit) return next(Object.assign(new Error('too large'), { status: 413, limit: opts.limit }));
      req.body = Object.fromEntries(new URLSearchParams(req._bytes.toString('utf8')));
      req._consumed = true;
      next();
    };
  };
  return { factories: { json, urlencoded }, built };
}

function fakeRes() {
  const res: any = { statusCode: 200, headers: {} as Record<string, string>, body: undefined as unknown, headersSent: false };
  res.setHeader = (k: string, v: string) => { res.headers[k.toLowerCase()] = v; };
  res.end = (b: string) => { res.body = JSON.parse(b); res.headersSent = true; };
  return res;
}

function run(mw: any, method: string, url: string, bytes: Buffer | string, type = 'application/json') {
  const req: any = { method, url, originalUrl: url, headers: { 'content-type': type }, _bytes: Buffer.from(bytes) };
  const res = fakeRes();
  let nextErr: unknown = 'not called';
  mw(req, res, (e?: unknown) => { nextErr = e; });
  return { req, res, nextErr };
}

const big = (n: number) => JSON.stringify({ pad: 'x'.repeat(n) });

describe('SR-15 body limits: the plan per route', () => {
  it('gives every ordinary route the small default (256 KiB JSON and urlencoded)', () => {
    expect(DEFAULT_JSON_LIMIT_BYTES).toBe(256 * 1024);
    expect(DEFAULT_URLENCODED_LIMIT_BYTES).toBe(256 * 1024);
    for (const url of ['/api/v1/alerts/A-1/status', '/api/v1/response/actions', '/api/v1/scoring/composite',
      '/api/v1/agent-control/admin/enrolment-tokens', '/api/v1/agent-control/admin/devices/DEV-1/reversals', '/api/v1/agent/enrol']) {
      expect(bodyPlanFor('POST', url, ON)).toMatchObject({ parse: 'json', limitBytes: DEFAULT_JSON_LIMIT_BYTES, keepRaw: false, route: 'default' });
    }
  });

  it('never parses agent routes before the guard, whatever the case, trailing slash or query', () => {
    for (const url of ['/api/v1/agent-control/session', '/api/v1/agent-control/events', '/api/v1/agent-control/posture',
      '/api/v1/agent-control/renew', '/api/v1/agent-control/artefact-uploads/c/complete',
      '/api/v1/agent-control/artefact-uploads/c/chunks/0', '/API/V1/Agent-Control/Session/', '/api/v1/agent-control/events?x=1',
      '/api/v1/agent-control/administrator']) {
      expect(bodyPlanFor('POST', url, ON)).toMatchObject({ parse: 'none' });
    }
  });

  it('leaves the two gateway-authenticated perimeter routes to the guard, and only those (decision 15)', () => {
    for (const url of ['/api/v1/integrations/web-gateway/ingest/access-log', '/api/v1/integrations/web-gateway/gateway/acl-check/']) {
      expect(bodyPlanFor('POST', url, ON)).toMatchObject({ parse: 'none' });
    }
    for (const url of ['/api/v1/integrations/web-gateway/acl-check', '/api/v1/integrations/web-gateway/rules',
      '/api/v1/integrations/web-gateway/ingest/access-log-x', '/api/v1/integrations/dlp/test']) {
      expect(bodyPlanFor('POST', url, ON)).toMatchObject({ parse: 'json', route: 'default' });
    }
  });

  it('gives enrolment (unauthenticated) 64 KiB and keeps the raw bytes for its body signature', () => {
    expect(bodyPlanFor('POST', '/api/v1/agent-control/enrol', OFF)).toMatchObject({ parse: 'json', limitBytes: AGENT_ENROL_LIMIT_BYTES, keepRaw: true });
    expect(bodyPlanFor('POST', '/API/v1/agent-control/ENROL/?a=b', OFF)).toMatchObject({ parse: 'json', limitBytes: 64 * 1024, keepRaw: true });
  });

  it('raises the limit only for policy publishing (1 MiB) and the v1 report while it is enabled (5 MiB)', () => {
    expect(bodyPlanFor('POST', '/api/v1/agent-control/admin/policies', OFF)).toMatchObject({ parse: 'json', limitBytes: POLICY_PUBLISH_LIMIT_BYTES });
    expect(bodyPlanFor('GET', '/api/v1/agent-control/admin/policies', OFF)).toMatchObject({ limitBytes: DEFAULT_JSON_LIMIT_BYTES });
    expect(bodyPlanFor('POST', '/api/v1/agent/report', ON)).toMatchObject({ parse: 'json', limitBytes: V1_AGENT_REPORT_LIMIT_BYTES });
    expect(bodyPlanFor('POST', '/api/v1/agent/report', OFF)).toMatchObject({ parse: 'none' });
    const upload = { route: 'POST /api/v1/endpoint-security/malware/scans', limitBytes: 8 * 1024 * 1024 };
    expect(largerLimitRoutes(OFF)).toEqual([{ route: 'POST /api/v1/agent-control/admin/policies', limitBytes: 1024 * 1024 }, upload]);
    expect(largerLimitRoutes(ON)).toEqual([
      { route: 'POST /api/v1/agent-control/admin/policies', limitBytes: 1024 * 1024 },
      upload,
      { route: 'POST /api/v1/agent/report', limitBytes: 5 * 1024 * 1024 },
    ]);
  });

  it('decision 15: 8 MiB for upload scans; the agent telemetry ingest is read by its guard', () => {
    expect(bodyPlanFor('POST', '/api/v1/endpoint-security/malware/scans', OFF)).toMatchObject({ parse: 'json', limitBytes: 8 * 1024 * 1024 });
    expect(bodyPlanFor('GET', '/api/v1/endpoint-security/malware/scans', OFF)).toMatchObject({ limitBytes: DEFAULT_JSON_LIMIT_BYTES });
    expect(bodyPlanFor('POST', '/api/v1/endpoint-security/av/scans', OFF)).toMatchObject({ limitBytes: DEFAULT_JSON_LIMIT_BYTES });
    expect(bodyPlanFor('POST', '/api/v1/agent/telemetry', OFF)).toMatchObject({ parse: 'none' });
    expect(bodyPlanFor('POST', '/api/v1/agent/telemetry', ON)).toMatchObject({ parse: 'none' });
  });
});

describe('SR-15 body limits: the middleware', () => {
  it('builds each parser once, up front', () => {
    const { factories, built } = fakeFactories();
    const mw = bodyLimitMiddleware(factories as any, ON);
    const n = built.length;
    run(mw, 'POST', '/api/v1/alerts/A/status', '{"status":"closed"}');
    run(mw, 'POST', '/api/v1/agent-control/admin/policies', '{}');
    expect(built.length).toBe(n);
    expect(built.filter((b) => b.kind === 'json').map((b) => [b.limit, b.raw])).toEqual([
      [256 * 1024, false], [64 * 1024, true], [1024 * 1024, false], [8 * 1024 * 1024, false], [5 * 1024 * 1024, false],
    ]);
  });

  it('parses a small body on an ordinary route', () => {
    const { factories } = fakeFactories();
    const r = run(bodyLimitMiddleware(factories as any, OFF), 'POST', '/api/v1/alerts/A/status', '{"status":"closed"}');
    expect(r.nextErr).toBeUndefined();
    expect(r.req.body).toEqual({ status: 'closed' });
    expect(r.req.rawBody).toBeUndefined();
  });

  it('answers 413 problem+json for a JSON or form body over 256 KiB on an ordinary route', () => {
    const { factories } = fakeFactories();
    const mw = bodyLimitMiddleware(factories as any, OFF);
    const r = run(mw, 'POST', '/api/v1/response/actions?q=secret', big(300 * 1024));
    expect(r.nextErr).toBe('not called');
    expect(r.res.statusCode).toBe(413);
    expect(r.res.headers['content-type']).toBe('application/problem+json');
    expect(r.res.headers.connection).toBe('close');
    expect(r.res.body).toMatchObject({ status: 413, title: 'Request body too large', limit_bytes: 256 * 1024, instance: '/api/v1/response/actions' });
    const f = run(mw, 'POST', '/api/v1/alerts/A/status', `a=${'x'.repeat(300 * 1024)}`, 'application/x-www-form-urlencoded');
    expect(f.res.statusCode).toBe(413);
  });

  it('answers 400 with a fixed title (no echo of the input) for invalid JSON', () => {
    const { factories } = fakeFactories();
    const r = run(bodyLimitMiddleware(factories as any, OFF), 'POST', '/api/v1/alerts/A/status', '{"secret": nope');
    expect(r.res.statusCode).toBe(400);
    expect(r.res.body.title).toBe('Invalid request body');
    expect(JSON.stringify(r.res.body)).not.toContain('nope');
  });

  it('passes errors that are not client errors on to Express', () => {
    const { factories } = fakeFactories();
    const boom = new Error('boom');
    const mw = bodyLimitMiddleware({ ...factories, json: () => (_q: any, _s: any, next: any) => next(boom) } as any, OFF);
    expect(run(mw, 'POST', '/api/v1/alerts/A', '{}').nextErr).toBe(boom);
  });

  it('leaves agent route bodies unread for AgentRequestGuard (5 MiB events batch included)', () => {
    const { factories } = fakeFactories();
    const r = run(bodyLimitMiddleware(factories as any, OFF), 'POST', '/api/v1/agent-control/events', big(4 * 1024 * 1024));
    expect(r.nextErr).toBeUndefined();
    expect(r.req.body).toBeUndefined();
    expect(r.req._consumed).toBeUndefined();
    expect(r.req.rawBody).toBeUndefined();
  });

  it('keeps the raw enrolment bytes and refuses an enrolment over 64 KiB', () => {
    const { factories } = fakeFactories();
    const mw = bodyLimitMiddleware(factories as any, OFF);
    const ok = run(mw, 'POST', '/api/v1/agent-control/enrol', '{"device_id":"DEV-1"}');
    expect(ok.req.body).toEqual({ device_id: 'DEV-1' });
    expect(Buffer.isBuffer(ok.req.rawBody) && ok.req.rawBody.toString()).toBe('{"device_id":"DEV-1"}');
    expect(run(mw, 'POST', '/api/v1/agent-control/enrol', big(65 * 1024)).res.statusCode).toBe(413);
  });

  it('accepts a 900 KB policy publish but a 300 KB body anywhere else in admin is refused', () => {
    const { factories } = fakeFactories();
    const mw = bodyLimitMiddleware(factories as any, OFF);
    expect(run(mw, 'POST', '/api/v1/agent-control/admin/policies', big(900 * 1024)).nextErr).toBeUndefined();
    expect(run(mw, 'POST', '/api/v1/agent-control/admin/policies', big(1100 * 1024)).res.statusCode).toBe(413);
    expect(run(mw, 'POST', '/api/v1/agent-control/admin/tenant-settings', big(300 * 1024)).res.statusCode).toBe(413);
  });

  it('v1 report: unread while switched off (the route answers 410), 5 MiB while on', () => {
    const off = run(bodyLimitMiddleware(fakeFactories().factories as any, OFF), 'POST', '/api/v1/agent/report', big(6 * 1024 * 1024));
    expect(off.nextErr).toBeUndefined();
    expect(off.req._consumed).toBeUndefined();
    const mwOn = bodyLimitMiddleware(fakeFactories().factories as any, ON);
    expect(run(mwOn, 'POST', '/api/v1/agent/report', big(1024 * 1024)).nextErr).toBeUndefined();
    expect(run(mwOn, 'POST', '/api/v1/agent/report', big(6 * 1024 * 1024)).res.statusCode).toBe(413);
  });

  it('streams uploads: an octet-stream body is never read by the JSON or form parser', () => {
    const { factories } = fakeFactories();
    const mw = bodyLimitMiddleware(factories as any, OFF);
    const r = run(mw, 'POST', '/api/v1/agent-control/admin/software-packages/vlc?platform=windows', Buffer.alloc(1024 * 1024), 'application/octet-stream');
    expect(r.nextErr).toBeUndefined();
    expect(r.req._consumed).toBeUndefined();
  });
});

describe('SR-15 body limits: main.ts wiring', () => {
  const main = readFileSync(join(__dirname, 'main.ts'), 'utf8');
  it('turns Nest\'s own body parser off and installs these limits instead of a global 16 MB parser', () => {
    expect(main).toMatch(/NestFactory\.create\(AppModule, \{[^}]*bodyParser: false/);
    expect(main).toMatch(/installBodyLimits\(app, \{ json: express\.json, urlencoded: express\.urlencoded \}/);
    expect(main).not.toMatch(/16mb/);
    expect(main).not.toMatch(/app\.use\(express\.(json|urlencoded)\(/);
  });
});

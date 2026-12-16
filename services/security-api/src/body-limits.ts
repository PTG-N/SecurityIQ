/**
 * Request body parsing and size limits for the whole API (SR-15, decision 12).
 *
 * One small default for every JSON and urlencoded body, and a larger limit
 * only on the routes listed in BODY_ROUTES. Nothing in the product sends a
 * large JSON body except those routes: operator requests are a few hundred
 * bytes to a few KB, and every upload (software packages, pushed artefacts,
 * agent artefact chunks) is streamed as `application/octet-stream`, which
 * these JSON and urlencoded parsers never read.
 *
 * Agent routes (`/api/v1/agent-control/*` except `enrol` and `admin/*`) are
 * NOT parsed here at all: AgentRequestGuard reads the body with the route's
 * own cap AFTER it has checked the device, its key and certificate, verifies
 * the request signature over those bytes, and only then parses the JSON
 * (`@AgentJsonBody`, agent-request.guard.ts). Enrolment is unauthenticated
 * by nature and gets its own 64 KiB parser that keeps the raw bytes for the
 * body signature.
 *
 * `NestFactory.create` must be called with `bodyParser: false`: otherwise
 * Nest adds its own JSON parser (100 KB, no raw bytes) after this one, and
 * it would parse the agent routes before the guard.
 *
 * Kept free of Express imports (the parsers are passed in) so the routing
 * can be specified without node_modules.
 */

export const DEFAULT_JSON_LIMIT_BYTES = 256 * 1024;
export const DEFAULT_URLENCODED_LIMIT_BYTES = 256 * 1024;

/** Where a request body goes. */
export type RoutePlan =
  | { parse: 'json'; limitBytes: number; keepRaw: boolean }
  /** Not read here: the route reads it itself (guard after authentication) or needs none. */
  | { parse: 'none'; why: string };
export type BodyPlan = RoutePlan & { route: string };

export interface BodyRoute {
  /** Human-readable name, listed in DEPLOY-SERVER.md and the spec. */
  route: string;
  method: 'POST';
  /** Matched against the path without its query, case-insensitively, like Express routing. */
  path: RegExp;
  plan: (opts: BodyLimitOptions) => RoutePlan;
}

export interface BodyLimitOptions {
  /** INGEST_V1_AGENT_REPORT_ENABLED (SR-01). The v1 report body is not even parsed while it is off. */
  v1AgentReportEnabled: boolean;
}

/** The v1 posture route's limit: the same 5 MiB as the authenticated `agent-control/posture`, which carries the same report. */
export const V1_AGENT_REPORT_LIMIT_BYTES = 5 * 1024 * 1024;
/** Signed policy is capped at 256 KiB of section text; sections sent as JSON strings are escaped, so allow 4x. */
export const POLICY_PUBLISH_LIMIT_BYTES = 1024 * 1024;
export const AGENT_ENROL_LIMIT_BYTES = 64 * 1024;
/** Decision 15 (detect lane): up to 8 uploaded files of 4 MiB, base64 in JSON. */
export const MALWARE_UPLOAD_LIMIT_BYTES = 8 * 1024 * 1024;

/**
 * Routes that do not use the default. Order matters: the first match wins.
 * Every route that gets MORE than the default is listed in
 * docs/agent/DEPLOY-SERVER.md ("Request body limits").
 */
export const BODY_ROUTES: BodyRoute[] = [
  {
    route: 'POST /api/v1/agent-control/enrol',
    method: 'POST',
    path: /^\/api\/v1\/agent-control\/enrol\/?$/i,
    plan: () => ({ parse: 'json', limitBytes: AGENT_ENROL_LIMIT_BYTES, keepRaw: true }),
  },
  {
    route: 'POST /api/v1/agent-control/admin/policies',
    method: 'POST',
    path: /^\/api\/v1\/agent-control\/admin\/policies\/?$/i,
    plan: () => ({ parse: 'json', limitBytes: POLICY_PUBLISH_LIMIT_BYTES, keepRaw: false }),
  },
  {
    route: 'POST /api/v1/endpoint-security/malware/scans',
    method: 'POST',
    path: /^\/api\/v1\/endpoint-security\/malware\/scans\/?$/i,
    plan: () => ({ parse: 'json', limitBytes: MALWARE_UPLOAD_LIMIT_BYTES, keepRaw: false }),
  },
  {
    // Decision 15: the scoped name of agent-control/events; AgentRequestGuard
    // reads the body after authentication, like every agent-control route.
    route: 'POST /api/v1/agent/telemetry',
    method: 'POST',
    path: /^\/api\/v1\/agent\/telemetry\/?$/i,
    plan: () => ({ parse: 'none', why: 'read by AgentRequestGuard after authentication, with the route\'s @AgentJsonBody cap' }),
  },
  {
    route: 'POST /api/v1/agent/report',
    method: 'POST',
    path: /^\/api\/v1\/agent\/report\/?$/i,
    plan: (o) => (o.v1AgentReportEnabled
      ? { parse: 'json', limitBytes: V1_AGENT_REPORT_LIMIT_BYTES, keepRaw: false }
      : { parse: 'none', why: 'INGEST_V1_AGENT_REPORT_ENABLED is off: the route answers 410 without reading the body' }),
  },
];

/**
 * Every agent-control route except `enrol` and `admin/*`, and the two
 * gateway-authenticated perimeter routes (decision 15: an access gateway's
 * access-log ingest and ACL question): read by AgentRequestGuard after
 * authentication.
 */
const AGENT_GUARDED_PATH = /^\/api\/v1\/(agent-control\/(?!admin(\/|$))|integrations\/web-gateway\/(ingest\/access-log|gateway\/acl-check)\/?$)/i;

export function pathOf(url: unknown): string {
  const s = typeof url === 'string' ? url : '';
  const q = s.search(/[?#]/);
  return q === -1 ? s : s.slice(0, q);
}

/** What happens to the body of `method url`. Pure; the middleware below acts on it. */
export function bodyPlanFor(method: string, url: string, opts: BodyLimitOptions): BodyPlan {
  const path = pathOf(url);
  const m = String(method ?? '').toUpperCase();
  for (const r of BODY_ROUTES) {
    if (r.method === m && r.path.test(path)) return { ...r.plan(opts), route: r.route };
  }
  if (AGENT_GUARDED_PATH.test(path)) {
    return { parse: 'none', route: 'agent-control (guarded)', why: 'read by AgentRequestGuard after authentication, with the route\'s @AgentJsonBody cap' };
  }
  return { parse: 'json', limitBytes: DEFAULT_JSON_LIMIT_BYTES, keepRaw: false, route: 'default' };
}

/** The Express parser factories (express.json / express.urlencoded), passed in. */
export interface ParserFactories {
  json: (opts: { limit: number; verify?: (req: any, res: unknown, buf: Buffer) => void }) => Middleware;
  urlencoded: (opts: { limit: number; extended: boolean }) => Middleware;
}
type Middleware = (req: any, res: any, next: (err?: unknown) => void) => void;

/**
 * One middleware that sends each request to the parser its plan names. The
 * parsers are built once. urlencoded bodies get the small default on every
 * route that is parsed here (no route needs a form body).
 */
export function bodyLimitMiddleware(factories: ParserFactories, opts: BodyLimitOptions): Middleware {
  const keepRaw = (req: any, _res: unknown, buf: Buffer) => { req.rawBody = Buffer.from(buf); };
  const jsonParsers = new Map<string, Middleware>();
  const jsonFor = (limit: number, raw: boolean): Middleware => {
    const key = `${limit}|${raw}`;
    let p = jsonParsers.get(key);
    if (!p) {
      p = factories.json(raw ? { limit, verify: keepRaw } : { limit });
      jsonParsers.set(key, p);
    }
    return p;
  };
  // Build the fixed set up front so a request never allocates a parser.
  jsonFor(DEFAULT_JSON_LIMIT_BYTES, false);
  for (const r of BODY_ROUTES) {
    const plan = r.plan(opts);
    if (plan.parse === 'json') jsonFor(plan.limitBytes, plan.keepRaw);
  }
  const urlencoded = factories.urlencoded({ limit: DEFAULT_URLENCODED_LIMIT_BYTES, extended: true });

  return (req, res, next) => {
    const plan = bodyPlanFor(req.method, req.originalUrl ?? req.url, opts);
    if (plan.parse === 'none') return next();
    const json = jsonFor(plan.limitBytes, plan.keepRaw);
    const fail = (err: unknown) => (sendParserError(req, res, err) ? undefined : next(err));
    json(req, res, (err?: unknown) => (err ? fail(err) : urlencoded(req, res, (e?: unknown) => (e ? fail(e) : next()))));
  };
}

const PARSER_TITLES: Record<number, string> = {
  400: 'Invalid request body', 413: 'Request body too large', 415: 'Unsupported request body encoding',
};

/**
 * body-parser errors (413 too large, 400 bad JSON, 415 charset) happen
 * before Nest routing, so Nest's ProblemFilter never sees them. Answer them
 * in the API's problem+json shape with a fixed title (the parser's message
 * can echo input). Returns false for anything that is not a client error.
 */
export function sendParserError(req: any, res: any, err: unknown): boolean {
  const status = Number((err as { status?: unknown; statusCode?: unknown })?.status ?? (err as { statusCode?: unknown })?.statusCode);
  if (!Number.isInteger(status) || status < 400 || status > 499 || !res || typeof res.end !== 'function') return false;
  if (res.headersSent) return false;
  const body: Record<string, unknown> = {
    type: 'https://securityiq/errors/request-body', title: PARSER_TITLES[status] ?? 'Invalid request body', status,
    instance: pathOf(req?.originalUrl ?? req?.url), timestamp: new Date().toISOString(),
  };
  if (status === 413) body.limit_bytes = Number((err as { limit?: unknown }).limit) || undefined;
  res.statusCode = status;
  res.setHeader?.('Content-Type', 'application/problem+json');
  // The rest of an oversized body is not read: close the connection after answering.
  if (status === 413) res.setHeader?.('Connection', 'close');
  res.end(JSON.stringify(body));
  return true;
}

/** Install on a Nest/Express app created with `bodyParser: false`. */
export function installBodyLimits(app: { use: (mw: Middleware) => unknown }, factories: ParserFactories, opts: BodyLimitOptions): void {
  app.use(bodyLimitMiddleware(factories, opts));
}

/** Every route whose JSON limit is larger than the default (for the docs and the startup log). */
export function largerLimitRoutes(opts: BodyLimitOptions): Array<{ route: string; limitBytes: number }> {
  const out: Array<{ route: string; limitBytes: number }> = [];
  for (const r of BODY_ROUTES) {
    const plan = r.plan(opts);
    if (plan.parse === 'json' && plan.limitBytes > DEFAULT_JSON_LIMIT_BYTES) {
      out.push({ route: r.route, limitBytes: plan.limitBytes });
    }
  }
  return out;
}

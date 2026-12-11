# Proposal (control-plane lane): agent JSON is read and parsed after authentication

**Status (control-plane round 12, 11 Dec 2026):** APPLIED by the control-plane lane under decision 12, in `services/security-api/src/body-limits.ts` (called from `main.ts`, Nest's own parser off). Default 256 KiB; larger limits and the full route list in `DEPLOY-SERVER.md` ("Request body limits"). The e2e spec installs the same parsers.

**Status (core round 6, 10 Dec 2026):** ACCEPTED, NOT APPLIED by core: `services/security-api/src/main.ts` is outside the core lane's folders (CLAUDE.md), so the architect must apply the `main.ts` change or assign it. Agent side needs nothing: event batches are already capped at 5 MB and the agent's posture batches are well under the 5 MiB route cap.

**Status:** proposed, 10 Dec 2026 (round 7). The control-plane half is merged on
`lane/control-plane`; the `main.ts` half below needs the core lane (or the
architect: `main.ts` is outside every lane).
**Finding:** SR-15 (`docs/agent/reviews/2026-12-10-security-review.md`).
**Touches:** `services/security-api/src/main.ts` only.

## Problem

`main.ts` installs `express.json({ limit: '16mb', verify })` for every route.
For `/api/v1/agent-control/*` it parses (and copies into `req.rawBody`) up to
16 MB of JSON from anyone, before `AgentRequestGuard` runs. Enrolment is
unauthenticated by nature, and every other agent route is parsed before its
signature is checked.

## Already done in the control-plane lane

- Every guarded JSON route carries `@AgentJsonBody(maxBytes)`: session and
  events 5 MiB, posture 5 MiB, renew and artefact complete 64 KiB.
- When the body has NOT been parsed yet, the guard checks the device, its
  enrolled key and certificate, then reads the raw body with a hard cap
  (Content-Length over the cap is a 413 before a byte is read), verifies the
  signature over those bytes, and only then `JSON.parse`s it into `req.body`
  (415 for another content type, 400 for invalid JSON).
- When the body HAS been parsed (today), the guard still enforces the
  per-route cap on `req.rawBody`.
- Rate limits are taken before the database per verified certificate (or per
  client address), and per device only after the signature verifies.

## Change (main.ts)

Stop the global JSON parser from touching agent-control routes, and give
enrolment its own small parser:

```diff
-  app.use(express.json({
-    limit: '16mb',
-    // Agent request signatures cover the exact bytes sent (docs/agent/WIRE.md),
-    // so keep them for the agent-control routes only.
-    verify: (req: any, _res: unknown, buf: Buffer) => {
-      if (req.originalUrl?.startsWith('/api/v1/agent-control/')) req.rawBody = Buffer.from(buf);
-    },
-  }));
+  // Agent-control routes: enrolment (unauthenticated) gets a 64 KiB parser that
+  // keeps the raw bytes for its body signature; every other agent route is
+  // read and parsed by AgentRequestGuard AFTER authentication (SR-15).
+  const agentEnrolJson = express.json({
+    limit: '64kb',
+    verify: (req: any, _res: unknown, buf: Buffer) => { req.rawBody = Buffer.from(buf); },
+  });
+  const generalJson = express.json({ limit: '16mb' });
+  app.use((req: any, res: any, next: any) => {
+    const url: string = req.originalUrl ?? '';
+    if (url.startsWith('/api/v1/agent-control/enrol')) return agentEnrolJson(req, res, next);
+    if (url.startsWith('/api/v1/agent-control/') && !url.startsWith('/api/v1/agent-control/admin/')) return next();
+    return generalJson(req, res, next);
+  });
```

Admin routes (`/api/v1/agent-control/admin/*`) are user routes and keep the
general parser.

## Tests

`agent-posture.spec.ts` ("AgentRequestGuard with AgentJsonBody") covers the
guard both ways: unparsed (read, verify, parse; 401 leaves the body unparsed;
413 before reading; 415; 400) and pre-parsed (cap still enforced). The e2e
spec (`agent-control.e2e.spec.ts`, CI) builds its app like `main.ts`; update
its parser setup the same way when this lands.

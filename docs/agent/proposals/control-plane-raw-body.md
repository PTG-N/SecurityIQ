# Proposal (control-plane lane): keep the raw request body for agent signatures

**Status:** applied by the core lane on 8 Dec 2026 (integration); type-check and e2e spec still to run in CI. 
**Touches:** `services/security-api/src/main.ts` (not owned by any agent lane).

## Problem

WIRE.md requires `X-SecurityIQ-Signature` to be verified over the **raw
request body**. `main.ts` installs `express.json({ limit: '16mb' })` with
`app.use(...)` before Nest registers anything else, so by the time a route or
guard runs the bytes are gone; only the parsed object remains. Re-serialising
it cannot reproduce Go's bytes (key order is kept, but HTML escaping and
number formatting differ), so the signature cannot be checked.

`AgentRequestGuard` therefore **fails closed**: with no `req.rawBody` every
`session`, `events` and `renew` call gets 401 (logged as "raw request body
unavailable"). `enrol` still works — key possession is proven by the CSR
self-signature — but the body signature that binds hostname, token and
platform to the key is checked only when the raw bytes are available. GET
(artefacts) is unaffected — it is signed over the request URI.

Nest's own `rawBody: true` option does not help: main.ts's parser runs first.

## Change

```ts
// main.ts
app.use(express.json({
  limit: '16mb',
  // Agent request signatures cover the exact bytes sent (docs/agent/WIRE.md).
  verify: (req: any, _res, buf) => {
    if (req.originalUrl?.startsWith('/api/v1/agent-control/')) req.rawBody = Buffer.from(buf);
  },
}));
```

Scoped to the agent-control prefix so no other route keeps a second copy of
its body. Nothing else changes; `/api/v1/agent/*` (v1 ingest) is untouched.

## Test

Add to an e2e spec: a signed `POST /api/v1/agent-control/session` with a
valid device key returns 200; the same request with one body byte changed
returns 401.

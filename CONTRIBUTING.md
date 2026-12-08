# Contributing to SecurityIQ

## Before your first commit

```bash
cp .env.example .env
```

**Never commit `.env`.** It is git-ignored, and so is `agent-state/`, which
contains the endpoint agent's **private key**. Publishing that key would let
anything impersonate an enrolled endpoint.

## Setup

```bash
npm install && ./scripts/demo-start.sh
```

## Before you push

```bash
npm test && npm run typecheck
```

```bash
cd agent/securityiq-agent && go test ./...
```

## Things that are deliberate, not accidental

Changing any of these needs a good reason — each exists because the alternative
produced a specific, observed failure.

**Row-level security is FORCED, and the app connects as a non-owner role.**
PostgreSQL exempts a table's owner from RLS unless forced, so an app connecting
as the owner has policies that pass review and enforce nothing. `GET /health`
reports `rlsForced` — treat `false` as an outage.

**Every request runs in one transaction with the tenant bound `is_local`.**
The tenant GUC is session state, and a session is a pooled connection. Setting
it outside a transaction lets a later query in the same request land on a
connection carrying a previous request's tenant.

**Rule results have four states, not two.** `pass` / `fail` / `error` /
`not_applicable`. An agent that could not *read* a control has not proven
non-compliance. Compliance rates exclude `error` and `not_applicable`.

**Response actions are a closed catalogue.** There is no `RUN_COMMAND`, and
adding one would make this a remote-execution platform regardless of policy.
New actions need a typed entry with declared reversibility and blast radius.

**Dispatch acceptance is not completion.** AWX returns 201 when it *accepts* a
job. An action only reaches `completed` when the external system confirms the
job succeeded.

**A vulnerability is resolved only when a rescan proves it.** Enforced by a
database CHECK constraint, not by convention.

**Audit is append-only and hash-chained.** `UPDATE` and `DELETE` are revoked at
the database level. `stableStringify` serialises Dates as ISO strings because
they round-trip through JSONB that way — recursing a Date as a plain object
broke the chain on records nobody had touched.

**Dev defaults fail loudly in production.** `config.ts` refuses to start if a
committed development credential is still in use with `NODE_ENV=production`.

## Adding a connector

Implement `Connector` in `modules/connectors/connector.ts`, declare the metadata
block (purpose, auth method, least-privilege permissions, residency), and map
output into the **existing** entities. Do not introduce a parallel model for a
new source — an alert is a `detection`, a config check is a `rule_result`, a CVE
is a `vulnerability`.

## Tests

Golden tests pin the five scoring engines to worked examples: `93.8` · `71` ·
`65` · `58` · `59.8`. If one fails, the engine changed — that is the point.

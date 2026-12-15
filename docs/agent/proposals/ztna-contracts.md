# Proposal: contract changes for private access and web filtering

Lane: ztna · Status: applied in batch Z by the ztna lane, authorised for
core-style contract commits in this batch (decision 14) · Design:
`docs/agent/ZTNA-SWG-DESIGN.md`

Each item lands in its own commit with its proto change, docs and tests.

## 1. Event types `access_connection` and `web_block`

- `internal/events/event.go`: `AccessConnection Type = "access_connection"`
  and `WebBlock Type = "web_block"`, both requiring `network` (the target or
  the queried name). Schema version 2.3.0 (2.2.0 is the vuln lane's `inventory_snapshot`).
- Both are **essential** (not in `agentrt.Optional`): a denied connection or
  a block is a security decision, not bulk telemetry.
- Server: `wire/events.ts` `EVENT_TYPES` and `EVENT_SCHEMA_VERSION`.
- `docs/agent/CONTRACTS.md` event table.

## 2. Artefact kind `ARTIFACT_KIND_WEB_CATEGORIES = 9`

- `agent.proto` enum value 9; `internal/agent/update.go` limit 50 MB;
  `module.ArtefactWebCategories`, readable through `module.VerifiedArtefacts`.
- Server: pushed kinds (`artifacts/artifact-ref.ts`), release kind CHECK
  widened by a new migration.
- Body format `securityiq.web-categories/v1` (design section 5.4).

## 3. Commands `APPLY_DNS_FILTER` and `REMOVE_DNS_FILTER`

- No parameters, no approval (they change only the DNS client
  configuration and are reversible; rule 7 needs a command, not a gate).
- Owner: `webfilter`. Proto `CommandType` values, Go and server catalogues,
  `agent_command_type_ck` widened by a new migration.

## 4. Runtime capabilities

- `module.GatewayDialer`: `DialGateway(ctx, module.GatewayTarget)
  (*tls.Conn, error)`. TLS 1.3, ALPN `h2`, the device's enrolment
  certificate as client certificate, the gateway certificate from signed
  policy as the **only** root, and the given server name. The module never
  sees the device key. Fails closed before enrolment.
- `module.IsolationView`: `CurrentIsolation() *module.IsolationStatus`, the
  registry's merged `IsolationReporter` report (nil when no module reports).
- `moduletest.Runtime` fakes both (`Gateway`, `Isolation`).

## 5. Signing domain `securityiq-access-policy-v1`

The command key signs the gateway's access policy document (design 3.2).
Server: `SIGNING_DOMAINS`. Agent side: `internal/accesspolicy`, golden
vector pinned in Go and TypeScript.

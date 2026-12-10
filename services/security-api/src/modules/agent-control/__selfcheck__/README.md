# agent-control self-check

The wire logic in `../wire/` is plain TypeScript with no dependency beyond
Node's standard library, so it can be checked without `node_modules`:

```bash
# from the repository root, Node 22+
node --experimental-strip-types --no-warnings \
  --import ./services/security-api/src/modules/agent-control/__selfcheck__/register.mjs \
  services/security-api/src/modules/agent-control/__selfcheck__/selfcheck.ts
```

`register.mjs` installs `loader.mjs`, which resolves the extensionless relative
imports the TypeScript compiler requires (`'./canonical'`) to `.ts` files.

What it checks — the interoperability points with the Go agent:

- the command signing golden vector from `docs/agent/WIRE.md`, byte for byte,
  and that `command_test.go` still pins the same string;
- Ed25519 sign/verify (including RFC 8032 test vector 1);
- the TypeScript command catalogue and event type list against the Go sources;
- parameter validation, queue/expiry rules, response eligibility, tokens,
  request signatures, the trusted-proxy certificate header and rate limiting;
- device CA issuance, verified by `node:crypto` and, when `openssl` is on the
  PATH, by `openssl verify -purpose sslclient` against an openssl-made CSR.

The Jest specs next to the services cover the same rules plus the Nest wiring;
CI runs those. This script exists so the signing bytes are proven against the
Go golden vector even where `npm install` is not possible.

## Go ↔ TypeScript interop (`interop.ts`)

Needs Node 22+ and Go (no node_modules, database or network):

```bash
# from the repository root
node --experimental-strip-types --no-warnings \
  --import ./services/security-api/src/modules/agent-control/__selfcheck__/register.mjs \
  services/security-api/src/modules/agent-control/__selfcheck__/interop.ts
```

It copies `agent/securityiq-agent` to a temporary directory, adds
`interop/interop_test.go.tmpl` there as `internal/interop/interop_test.go`
(a template, so it never builds in place) and runs it three times.

Since core round 6 the agent speaks only `https://` to a pinned CA (SR-05),
so the Go test servers are `httptest` TLS servers and the Node servers
serve TLS 1.3 with a certificate for 127.0.0.1 from a throwaway CA made
with the `openssl` CLI (`interop-tls.ts`), pinned through `$INTEROP_CA`.

0. **SR-04 path rules** (`interop-pathsafe.ts`,
   `interop/pathsafe_vectors_test.go.tmpl`): a Go helper inside the copied
   `internal/command/pathsafe` extracts every string literal of
   `pathsafe_test.go` with go/parser, adds ~120 extra vectors, and prints the
   real `LocalAbs` and `ForOS(windows|linux|darwin)` verdicts; the
   TypeScript port (`wire/pathsafe.ts`) and `checkKind('local_abs_path')`
   must give the same answer for every path.

0b. **SR-22 key rotation** (`interop-key-rotation.ts`,
   `interop/keyrotation_test.go.tmpl`; also runs alone): the golden vector
   and `key_rotation` notices signed by the OLD key of each provider
   (Ed25519 file → rotated file key, P-256 file → rotated file key, Key Vault
   HSM ES256) are checked by Go: the signing bytes are re-implemented in Go
   from the contract text AND taken from the agent's own
   `agent.KeyRotationSigningBytes` (core round 7); both must equal the TS
   bytes, and the REAL agent `sigkey` verifies the signature with the old key
   and refuses the new key, another device, another new key and not_before+1.

0c. **SR-22 re-sign after the switch** (`interop-key-resign.ts`,
   `interop/keyresign_test.go.tmpl`; also runs alone): a Node TLS server runs
   the control plane's key choice, `key_rotation` notice, release serving and
   the re-sign flow of `wire/key-resign.ts` (P-256 file provider, ES256). The
   REAL agent (with `Config.KeyClock` injected and moved together with the
   server's clock) installs a hash set, a query catalogue and policy 3 under
   the old key, takes the rotation, switches at not_before, and receives the
   spread re-sign (policy twice, one UpdateNotice per held artefact, same
   version and SHA-256). Before the re-sign nothing verifies with the new key
   alone; after not_before + 24 h and an agent restart the policy (announced
   in hello) and both artefacts verify with the new key alone and no longer
   with the old one. With the re-sign disabled the Go test fails (checked by
   hand, 10 Dec 2026).

1. the **real Go `controlplane.Client`** signs enrol, renew, session, events
   and artefact requests against a recording server; TypeScript verifies them
   with the guard's functions (`wire/request-auth.ts`), the CSR parser (proof
   of possession, CN) and the event validator, and refuses tampered copies;
2. TypeScript signs commands (`wire/command-wire.ts`, the code
   `AgentCommandService.issue` uses; including `BLOCK_HASH` with `expiresAt`
   and `INSTALL_SOFTWARE`/`UNINSTALL_SOFTWARE`), a policy and an artefact with
   **every `CommandKeyProvider`**: Ed25519 file, P-256 file, and the Key Vault
   EC-HSM ES256 provider (decision 8) against an in-process fake vault
   (`fake-key-vault.ts`: digest in, 64-byte r||s out, as Key Vault answers).
   It also issues certificates from the Go CSR with an Ed25519 CA and a P-256
   CA. The **real Go `controlplane.Client.Enrol` (accepts each
   `command_public_key`), `sigkey`, `command.Verifier`, `policy.Verify`,
   `crypto/x509` and `Client.SetClientCertificate`** accept them and reject
   tampering, replay and signatures made by another key. Each key set also
   signs a software manifest over the `securityiq-software-manifest-v1`
   signing bytes (decision 4); Go checks `agent.ManifestSigningBytes`
   equals the TS bytes, verifies it, decodes `module.SoftwareManifest` and
   matches the (unsigned) package sha256/size;
3. **streamed software packages** (core round 4): a Node HTTP server answers
   enrol, session and events like the control plane and serves artefacts
   with the controller's own code (`artifacts/artifact-files.ts`,
   `artifacts/artifact-serving.ts`). A ~50 MB package is published through
   `publishSoftwarePackage` (streamed upload; manifest from the computed
   sha256/size) and the manifest is signed by the Key Vault ES256 provider.
   The **real Go agent** (`agent.New` + `Run`, with a probe module holding the
   real runtime) enrols and calls `Runtime.FetchSoftwarePackage`: the package
   arrives with `Content-Length`, no signature header, and is verified
   against the signed manifest; agent heap and server RSS growth are
   asserted small. A package changed in storage after publishing is refused
   by the server (404) and the agent fails closed. The same agent is then
   announced a **kind 8 hash set** (`ARTIFACT_KIND_HASH_SET`) published
   through `artifacts/artifact-release.ts` (a lower version is refused,
   SR-07) by the session's `selectUpdateNotices`; it downloads it from
   `releaseToServe`, verifies the `securityiq-artifact-v1` signature (Key
   Vault ES256), installs it, reports `applied`, and
   `module.VerifiedArtefacts` returns the same bytes. Finally a **real
   posture report** (`collect.Sweep` + the supervisor's batch) goes through
   `Agent.ReportPosture` to `POST /api/v1/agent-control/posture` and passes
   `wire/posture.ts` for the authenticated device (SR-01);
4. **artefact upload** (`interop-upload.ts`, `interop/upload_test.go.tmpl`;
   runs when the agent tree has `internal/controlplane/upload.go`, and
   `INTEROP_AGENT_SRC` may point at another agent tree): a Node server serves
   the three upload routes with the controller's own code (the guard's
   bounded raw-body read and signature check, `artifacts/artefact-upload-flow.ts`
   over the filesystem store and an in-memory repository). The **real Go
   agent** uploads a 7-chunk bundle through `Runtime.UploadArtefact`, honours
   `429` + `Retry-After` from the real token bucket and resumes from `next`
   after an injected `503` without re-sending held chunks; the **real
   `controlplane.Client`** upload calls (the agent's request signing over raw
   chunk bytes, the GET URI and the complete JSON) drive a 3-chunk upload
   through 404 status, idempotent and conflicting chunks, complete, repeated
   complete (same ref) and a 409 on other values; a chunk signed over other
   bytes is 401, another device's command 404, and a final-result sha256
   mismatch 409. The stored bundles equal the originals.

## Postgres (`postgres.ts`)

Needs Node 22+, `psql` and a database already migrated (TypeORM, or CI):

```bash
PGURL=postgres://<owner>@<host>/<db> node --experimental-strip-types --no-warnings \
  --import ./services/security-api/src/modules/agent-control/__selfcheck__/register.mjs \
  services/security-api/src/modules/agent-control/__selfcheck__/postgres.ts
```

It runs the SAME SQL the services use, as `securityiq_app` under forced RLS:
decision 9 — 12 concurrent enrolments against `max_devices` 3 consume exactly
3 (with the row lock, and with the conditional UPDATE alone), single-use
races, revocation, the 90-day / `use_count` / group CHECKs, the append-only
`agent_enrolment_token_use`; decision 3 — the `accepted` and 24-hour deadline
CHECKs, software command types, and the deadline sweep failing exactly the
overdue accepted command with "no final result before deadline".
Agent operations (migration `1735900000000-ResponseAgentOperations`): the
four types insert as `response_action` rows with mode `agent_operation`,
`RUN_COMMAND` and `script` still fail their CHECKs, the approval SQL
(`wire/approval-sql.ts`) approves only the same type, device and tenant with
no failed gate in the batch, and a linked command goes accepted (24 h) →
succeeded while its action goes executing → completed.
Artefact uploads (migration `1735910000000-AgentArtefactUpload`, SQL in
`wire/artefact-upload-sql.ts`): 8 concurrent claims for one command create
exactly one upload, two racing completes apply once (30-day retention), the
chunk-count, sha256, size, complete-state and command FK CHECKs, RLS
isolation for reads and writes, no DELETE for `securityiq_app`, the
24-hour incomplete sweep (abandoned; old rejected marked deleted; a 23-hour
one kept), the retention sweep, and download only while complete and
unexpired.
Artefact releases (migration `1735950000000-AgentArtifactRelease`, SQL in
`wire/artifact-release-sql.ts`, SR-07): the trigger derives `version_key`,
refuses a lower, equal-but-respelled or overlapping version (SQLSTATE
SQ409), accepts further non-overlapping builds of the highest version;
10 concurrent publishes of versions 1–10 in random order leave accepted
versions strictly increasing in commit order; per-tenant versions, RLS,
no UPDATE/DELETE; `RELEASE_FOR_DEVICE_SQL` with `selectUpdateNotices`.
Command-key rotation (migration `1735960000000-AgentCommandKeyRotation`, SQL
in `wire/key-rotation-sql.ts`, SR-22): two concurrent starts record exactly
one rotation, the partial unique index refuses a second active one, the
hash/whole-second/key-length CHECKs, RLS both ways, no DELETE and no change
of key refs for the app, reported hashes and cached notices per device,
progress counts, the sweep after not_before + 24 h flagging exactly the live
devices that never reported the new key and completing the rotation
(idempotent, then immutable), re-enrolment clearing the flag, and a new
rotation after completion.
Re-sign after a key switch (migration `1735970000000-AgentKeyResign`, SQL in
`wire/key-resign-sql.ts`): queued only for a device that reported the old
key before (not one enrolled on the new key), idempotent, 8 concurrent
queues create one job, the due-time CHECK, due only at its spread time with
the rotation's new key, plan and delivery count stored, finish once then
immutable, no change of due_at and no DELETE for the app, RLS both ways,
expiry at the grace end once, and `agent_heartbeat.artifacts_held` writable.

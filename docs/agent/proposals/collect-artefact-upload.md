# Proposal: artefact bundle upload (`COLLECT_ARTEFACT`)

**Lane:** collect · **Date:** 9 Dec 2026 · **For:** core lane (proto,
WIRE.md, `internal/controlplane`, Runtime), control-plane lane (endpoint,
storage)

## Problem

`COLLECT_ARTEFACT` is approved through the decision gates and the server
describes it as "Copy one catalogued forensic artefact from an endpoint to
SecurityIQ", but there is no route for the bytes. `docs/agent/WIRE.md` has
only `events` (≤ 5 MB batches of `events.Event`) and `GET artifacts` (server
to agent). `CommandResult.output` is capped at 64 KiB by
`agent-command.service.ts` (`MAX_OUTPUT_BYTES`), and larger output is
replaced with `{"truncated": true}`.

Today the `collect` module therefore keeps the bundle on the device
(`<state>/modules/collect/bundles/`, pruned to the last N and a total size)
and completes the command with a summary: row counts, size, SHA-256 and a
capped excerpt. The SHA-256 lets a later upload be bound to the completed
command.

## Proposed wire contract (v1, JSON over HTTPS like the rest of WIRE.md)

### 1. Upload, chunked, bound to the command

```
POST /api/v1/agent-control/artefact-uploads/{command_id}/chunks/{index}
Content-Type: application/octet-stream
X-SecurityIQ-Upload-Total-Size: <bytes of the whole bundle>
X-SecurityIQ-Upload-Sha256:    <hex SHA-256 of the whole bundle>
X-SecurityIQ-Chunk-Sha256:     <hex SHA-256 of this chunk>
body: chunk bytes (≤ 4 MiB; all chunks except the last exactly 4 MiB)
→ 200 {"received": index, "next": index+1}
→ 409 if the chunk exists with a different hash; 200 if it is identical (retries are idempotent)
```

```
POST /api/v1/agent-control/artefact-uploads/{command_id}/complete
body: {"chunks": n, "size": bytes, "sha256": "<hex>", "format": "securityiq.collect.bundle/v1"}
→ 200 {"artefact_ref": "<server id>"}
```

The usual mTLS client certificate and request signature (WIRE.md
"Authentication") apply; the signature covers the raw chunk body, so a proxy
cannot alter it.

### 2. Server checks (control-plane lane)

- `command_id` exists, belongs to the calling device and tenant, has type
  `COLLECT_ARTEFACT`, and is in status `accepted` or `succeeded` (the agent
  may complete the command before or after uploading).
- One upload per command; `Total-Size` ≤ 200 MiB (tenant-configurable lower);
  at most `ceil(size / 4 MiB)` chunks; rate-limited per device.
- On `complete`: concatenate, check total size and SHA-256 against the
  headers **and** against `sha256` in the command's final result output.
  Mismatch → reject and audit.
- Store in object storage (tenant-scoped bucket, server-side encryption,
  retention per tenant policy, default 30 days), record
  `{tenant, device, command_id, artefact_id, sha256, size, stored_at}` in a
  new additive table (e.g. `agent_artefact_upload`) and audit
  `agent.artefact_uploaded`. Only `response:execute` holders can download.
- Incomplete uploads are deleted after 24 h.

### 3. Agent side (core lane)

- Add `Runtime.UploadArtefact(ctx, commandID string, r io.Reader, size int64, sha256 string) (ref string, err error)`
  as an optional interface (like `module.SoftwarePackages`), implemented in
  `internal/agentrt` over `internal/controlplane`, with retry and backoff and
  resume from the last acknowledged chunk.
- The `collect` module would then: write the bundle (as today), complete
  the command with the summary, call `UploadArtefact`, and delete the local
  bundle once a ref is returned (kept and pruned as today on failure). The
  summary's `upload` field becomes the ref.

### 4. Deadlines

Add `COLLECT_ARTEFACT: 3600` to `LONG_RUNNING_DEADLINE_SECONDS` so the final
result (and the upload) can arrive after `expires_at`. The upload endpoint
should accept chunks until that deadline plus a short grace period.

## Alternatives considered

- **Bundle in events:** abuses the event schema and the 5 MB batch limit;
  the server would store forensic data as telemetry rows.
- **Bundle in `CommandResult.output`:** capped at 64 KiB; raising it would
  push megabytes through the session long poll.
- **Pre-signed object-storage URL in the command:** puts a URL in a command
  (CONTRACTS.md: never URLs in commands) and moves trust to the storage
  provider.

# Proposal: artefact bundle upload (`COLLECT_ARTEFACT`)

**Status (core round 6, 9 Dec 2026):** APPLIED end to end: module (collect round 2), agent runtime `Host.Uploads` (core round 5), server endpoint and storage (control-plane round 6), devcp. The "until it lands" note in the Status section below is history.

**Lane:** collect · **Date:** 9 Dec 2026 · **For:** core lane (proto,
WIRE.md, `internal/controlplane`, Runtime), control-plane lane (endpoint,
storage)

## Status

**Accepted and implemented on the module side (collect lane, round 2,
9 Dec 2026).** The core lane fixed the contract in `docs/agent/WIRE.md`
("Artefact upload") and `internal/module/upload.go`
(`module.ArtefactUploads`, an optional Runtime capability). The runtime
implementation is the core lane's; until it lands, the module behaves as
before (bundle kept on the device, `upload: "unavailable"`).

What the `collect` module does (`internal/modules/collect/upload.go`):

- Writes the bundle, records it in `<state>/uploads.json` (bundle file →
  command id, size, SHA-256, deadline, state, attempts, ref), then completes
  the command with the summary. The summary's `upload` field is `"pending"`
  when the Runtime has the capability, `"unavailable"` when it does not, and
  `"skipped: the collection failed"` for a failed collection (the server
  only accepts uploads for `accepted`/`succeeded` commands).
- One uploader goroutine, tied to the module's lifecycle context, uploads
  one bundle at a time: at start-up (resume), when a bundle is queued, and
  on a retry tick with exponential backoff (30 s doubling to 15 min). Each
  attempt re-checks the file's size and SHA-256 against the record, checks
  `rt.Budget()`, and is bounded by the upload deadline.
- On success it records the `artefact_ref`, deletes the local bundle, drops
  the entry and logs the ref. No event is emitted: no event type fits
  (`response_action` belongs to `respond`).
- On failure the bundle stays (still subject to `bundle_keep` and
  `bundle_total_mb` pruning) and is retried until `issued_at` + 2 h (the
  server's `COLLECT_ARTEFACT` deadline) + 15 min (upload grace). After
  that the bundle is deleted and the entry dropped.
- Entries in `uploads.json` must name a plain `*.json` file in the bundle
  directory; anything else is ignored.

The rest of this document is the original proposal, kept for reference.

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

## Status: control-plane part implemented (control-plane lane round 6, 9 Dec 2026)

- Routes, checks and retries exactly as `WIRE.md` "Artefact upload",
  including `429` + `Retry-After`, the status body
  `{next, size, sha256, complete}` and idempotent `complete`.
- Storage: `ArtefactUploadStore` with a filesystem implementation under
  `AGENT_ARTEFACT_UPLOAD_DIR/<tenant>/`; object storage (tenant-scoped
  bucket, server-side encryption) can replace the provider. Record:
  `agent_artefact_upload` (migration `1735910000000`, forced RLS).
- Size cap `AGENT_ARTEFACT_UPLOAD_MAX_BYTES` (200 MiB) is server-wide:
  there is no tenant-settings mechanism yet, so "a tenant can set it lower"
  is not implemented per tenant.
- Retention `AGENT_ARTEFACT_RETENTION_DAYS` (30); incomplete uploads are
  deleted after 24 hours; download `GET admin/artefacts/{ref}` needs
  `response:execute` and is audited.


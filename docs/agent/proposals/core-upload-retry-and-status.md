# Proposal (applied 9 Dec 2026, see WIRE.md "Artefact upload"): artefact upload — rate limits, status and repeated `complete`

**Lane:** core · **Date:** 9 Dec 2026 · **For:** architect (contract),
control-plane lane (endpoint)

The core lane implemented "Artefact upload" (WIRE.md) exactly as written
(round 5). Three gaps showed up. None is a security flaw: the whole-file
SHA-256, checked by both sides, protects integrity. They affect whether
uploads finish.

## 1. A rate limit makes the upload fail for good

The collect proposal rate-limits uploads per device. The contract says the
agent does not retry 4xx (except that 409 is a hard failure). A `429`
therefore ends the upload, and the bundle stays on the device with no
automatic retry.

**Proposal:** a rate-limited request gets `429` with `Retry-After`
(seconds). The agent treats it like a 5xx: it waits at least
`Retry-After`, then resumes from `next`. Until this is agreed, the server
should not answer upload requests with 429. It should hold the request
instead, or answer `503`.

## 2. `GET` status does not say which bundle the server holds

`GET artefact-uploads/{id}` returns only `next`. If a device retries with
a different bundle for the same command (for example, the bundle was rebuilt
after a crash), the agent cannot tell. When the server already holds every
chunk, the agent sends only `complete`, and the server refuses it.

**Proposal:** add the stored values to the answer:
`{"next": n, "size": bytes, "sha256": "<hex>", "complete": bool}`. The agent
fails with a clear conflict before it reads or sends anything. This is an
additive change, and today's agent ignores the extra fields.

## 3. A repeated `complete` is not specified

If the `complete` answer is lost (timeout, connection reset), the agent
retries `complete`. The contract does not say what the server answers when
the upload is already complete.

**Proposal:** when the size and SHA-256 are the same, a repeated `complete`
returns `200` with the same `artefact_ref`. Different values get `409`.
devcp already does this.

## Agent-side note (no contract change)

The server accepts chunks only after it has recorded the command as
`accepted` or `succeeded`. That status reaches the server on the next
session poll, which the server can hold for up to 25 s. The agent
therefore waits until the command's queued results are acknowledged, for
at most 2 minutes, before its first upload request. This puts into code
the WIRE.md rule "the agent completes the command with its summary first,
then uploads".

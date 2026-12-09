# Proposal (core lane, round 4): streamed software packages

**Status:** proposed 9 Dec 2026, for the **control-plane** and **patch**
lanes. The agent side is done (`internal/agent/software.go`,
`controlplane.Client.FetchArtifactTo`, `cmd/devcp`). Reference:
`docs/agent/WIRE.md` "Software packages".

## What changed in the agent

- `ARTIFACT_KIND_SOFTWARE_PACKAGE` (6) is streamed to a 0600 temp file while
  hashed, and accepted only when byte count and SHA-256 equal the signed
  manifest's `size` and `sha256`. Memory use is independent of package size.
- The agent **no longer requires or checks** `X-SecurityIQ-Artifact-Signature`
  on kind 6: the signed manifest binds the hash. A header that is present but
  not valid base64 is still refused. Manifests (kind 7) still need their
  domain-separated signature, unchanged.
- Package cap: agent config `max_software_package_bytes`, default **2 GB**
  (was a fixed 100 MB). A manifest whose `size` exceeds the cap is refused
  before any byte is downloaded.
- Downloads abort after 2 minutes with no progress instead of a fixed
  10-minute total deadline.

Compatible both ways: today's server (in-memory, signs kind 6 raw, 100 MB)
keeps working with the new agent; the agent ignores the extra signature.

## Control-plane lane (`services/security-api/src/modules/agent-control/`)

Needed only to serve packages over 100 MB, but recommended now:

1. `artifacts/artifact-store.ts`
   - `ARTIFACT_MAX_BYTES.ARTIFACT_KIND_SOFTWARE_PACKAGE`: `2 * 1024 ** 3`,
     and update the comment ("verified in memory, hence 100 MB" is no longer
     true on the agent).
   - Add `open(ref): Promise<{ stream: Readable; size: number } | null>` to
     the store (file store: `fs.createReadStream` after the same `stat` checks
     `get` does). Keep `get` for the small kinds.
2. `artifactToSign` / `packageMatchesManifest`: for kind 6, do not load the
   bytes. Check `stat.size === manifest.size` and the SHA-256 by streaming
   the file once (or a `.sha256` sidecar written at publish time, compared
   with the manifest), and return "no signature needed" instead of
   `toSign`.
3. `agent-control.controller.ts` `artifact()`: for kind 6, set
   `Content-Length` and pipe the stream (`stream.pipe(res)` /
   `pipeline`), **without** `X-SecurityIQ-Artifact-Signature` and without
   calling the command signer (saves a KMS/HSM call per download). Every other
   kind is unchanged: in memory, signed over the raw bytes.
4. Issue-time check for INSTALL_SOFTWARE (`artifact-store.ts`, the function
   after `artifactToSign`): use `stat`, not a full read.
5. Reverse proxy / Nest body limits are not involved (GET response), but any
   proxy response-buffering limit must allow 2 GB streamed responses.
6. Spec: a 150 MB package (sparse temp file) is served with the right
   `Content-Length`, no signature header, and the process RSS does not grow
   by the package size.

## Patch lane (`internal/modules/software/`)

`install.go` has `maxPackageSize = 100 << 20 // matches the agent's artefact
cap` and `verifyPackage` refuses larger files. With the new agent cap a
package between 100 MB and 2 GB is downloaded and verified by the agent and
then refused by the module. Please:

- Drop the fixed constant, or raise it to `agent.DefaultMaxPackageBytes`
  (2 GB) — the module cannot import `internal/agent`; a literal `2 << 30`
  with a comment pointing at WIRE.md is fine. The agent has already enforced
  the configured cap against the signed manifest before the module sees the
  path.
- Keep the streamed re-hash in `verifyPackage` (it already uses `io.Copy`).

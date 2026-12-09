# Agent ↔ control-plane wire format (v1)

**Decision (8 Dec 2026):** the agent stays standard-library only, so v1 runs
as **JSON over HTTPS (HTTP/2) with mTLS**, not gRPC. The messages are the ones
in `proto/securityiq/agent/v1/agent.proto`, encoded with the protobuf JSON
mapping (lowerCamelCase is *not* used: field names are exactly the proto
snake_case names, enums as their string names, timestamps as RFC 3339 UTC,
`bytes` as standard base64). A later move to gRPC changes transport only.

All endpoints live under `/api/v1/agent-control/`, served by the NestJS module
`services/security-api/src/modules/agent-control/`.

## Transport trust (security review SR-05, SR-16)

- The server URL must be `https://`; the agent refuses anything else.
- The agent trusts only the pinned control-plane CA (`--ca` or `ca_file`),
  never the operating system's roots. Without a pin, `serve`, `join` and
  the legacy commands refuse to start. The command key is learned at
  enrolment, so this pin is what protects it.
- TLS verification cannot be skipped in a release build: the only code that
  sets `InsecureSkipVerify` is behind `//go:build devtls`
  (`internal/controlplane/devtls_on.go`), and `TestNoSkipVerifyInReleaseBuild`
  enforces it.
- Redirects are never followed; a 3xx answer is a failed request.

## Authentication

Every request after enrolment carries both:

1. **mTLS client certificate** issued at enrolment (CN = device id). In
   deployments where TLS terminates at a reverse proxy, the proxy forwards the
   verified certificate's SHA-256 fingerprint in `X-Client-Cert-Sha256`, and
   the API accepts that header only from the proxy's address.
2. **Request signature** (already used by the v1 agent): headers
   `X-SecurityIQ-Device`, `X-SecurityIQ-PublicKey` (hex Ed25519) and
   `X-SecurityIQ-Signature` (hex Ed25519 over the raw request body; for GET,
   over the request URI: path plus query string exactly as sent, e.g.
   `/api/v1/agent-control/artifacts/ARTIFACT_KIND_RULE_BUNDLE/2?platform=linux&arch=amd64`). The public key must match the one recorded at enrolment.

A request failing either check gets `401` with no detail beyond a request id.

## Endpoints

| Method and path | Request body | Response body | Notes |
| --- | --- | --- | --- |
| `POST enrol` | `EnrolRequest` | `EnrolResponse` | Only call without a client certificate. Token is single use and burned on success. Signs the CSR with the tenant's device CA. Returns `command_public_key`. |
| `POST renew` | `RenewRequest` | `RenewResponse` | Renew when less than 30% of the certificate lifetime remains. |
| `POST session` | `SessionRequest` | `SessionResponse` | Long poll, see below. |
| `POST events` | `EventBatch` | `UploadAck` | Up to 1,000 events or 5 MB per batch. Validates every event against the closed type list; invalid events are counted in `rejected`, never stored. |
| `GET artifacts/{kind}/{version}?platform=&arch=` | — | raw bytes | Header `X-SecurityIQ-Artifact-Signature` = base64 command-key signature (Ed25519, or ES256 r||s; see "Signing keys") over the artefact signing bytes (see "Artefact signature"; software manifests, kind 7, use their own domain and packages, kind 6, are bound by their signed manifest; see "Software packages"). The agent also checks the bytes against the SHA-256 in the `UpdateNotice`. Rule bundles are applied at once; other kinds are installed at `<state>/artifacts/<KIND>/current` next to `<KIND>/<version>` and its `.sig`. Modules read rule bundles, YARA sets, hash sets and the patch and query catalogues only through `module.VerifiedArtefacts`, which re-verifies the signature on every read; agent binaries are staged for the service wrapper (release lane). |

### Session long poll

Replaces the bidirectional `Session` stream for v1:

```
SessionRequest  { hello?: Hello, heartbeat: Heartbeat,
                  command_results: CommandResult[], policy_ack?: PolicyAck,
                  update_status: UpdateStatus[] }
SessionResponse { messages: ServerMessage[], poll_after_seconds: number }
```

- The server holds the request open for up to **25 seconds** and returns as
  soon as a message is queued for the device (or empty at timeout).
- `hello` is sent on the first poll after start-up or reconnect.
- The agent polls again immediately after a response that carried messages,
  otherwise after `poll_after_seconds` (server default 0 = immediately).
- On network errors the agent backs off exponentially with jitter, 1 s to
  5 min. Commands are delivered **at least once**; the agent's replay store
  makes execution at most once.
- A command not acknowledged within its `expires_at` is marked expired by the
  server and never re-sent.

## Signing keys: Ed25519 or P-256 (decision 8)

`EnrolResponse.command_public_key` is either a 32-byte raw Ed25519 key or a
DER SubjectPublicKeyInfo holding an ECDSA P-256 key. Every signature below
(commands, policy, artefacts) is then either a 64-byte Ed25519 signature, or
an ES256 signature: ECDSA P-256 over SHA-256 of the signed bytes, as the
64-byte `r||s` form that Azure Key Vault returns. **Only** that form is
accepted; ASN.1 DER is refused (security review SR-21). Servers should
normalise to low S (`s <= n/2`, replace `s` with `n - s` otherwise); devcp
does, and a later agent may require it. P-256 lets the key stay inside a Key
Vault Managed HSM. Agent: `internal/sigkey`.

## Long-running commands (decision 3)

A module may answer a command with `COMMAND_STATUS_ACCEPTED`: the work has
started and will outlast the command deadline. The final status arrives in a
later `CommandResult` with the same `command_id`. The server keeps such a
command open until the final result or a per-type deadline (24 hours for
`INSTALL_PATCHES`, `INSTALL_SOFTWARE` and `UNINSTALL_SOFTWARE`; 2 hours for
`COLLECT_ARTEFACT`) and then marks it failed.

## Command signature

The server signs every `Command` with the tenant's command key (Ed25519, or ES256 from the Key Vault HSM; decision 8). The
signed bytes are **not JSON**. They are a sequence of fields, each written as
`<decimal byte length>:<bytes>\n` (length in UTF-8 bytes), in this order:

1. the literal `securityiq-command-v1`
2. `id`
3. `type` (the enum name, e.g. `QUARANTINE_FILE`)
4. `device_id`
5. `approval_ref` (empty string allowed)
6. `issued_at` as Unix seconds
7. `expires_at` as Unix seconds
8. the number of params
9. for each param, sorted by key (byte order): the key, then the value

Golden vector (also pinned by `TestSigningBytesGolden` in Go):

```
id=cmd-1 type=QUARANTINE_FILE device_id=DEV-0123456789ABCDEF approval_ref=gate-7
issued_at=1765195200 expires_at=1765195500
params={ path: "C:\Users\x\évil.exe", sha256: "abab…ab" (64 chars) }
```

signs exactly:

```
21:securityiq-command-v1
5:cmd-1
15:QUARANTINE_FILE
20:DEV-0123456789ABCDEF
6:gate-7
10:1765195200
10:1765195500
1:2
4:path
20:C:\Users\x\évil.exe
6:sha256
64:abababababababababababababababababababababababababababababababab
```

(`é` is two bytes, so the path is 20 bytes long.) The control plane must keep
a unit test with this exact vector.

Server rules before issuing a command:

- `type` must be in the agent catalogue and, for response actions, have
  `mode: 'edr_delegate'` in the server `ACTION_CATALOGUE`.
- Response actions are issued only by the dispatcher after the eight decision
  gates pass; `approval_ref` is the `decision_gate_evaluation` id.
- Lifetime at most 15 minutes. Params exactly as declared in the agent spec.

## Artefact signature (security review SR-07)

Every pushed artefact kind (agent binary, rule bundle, YARA set, patch and
query catalogues, hash set) is signed over length-prefixed fields, each
`<decimal byte length>:<bytes>\n`, in this order:

1. the literal `securityiq-artifact-v1`
2. the kind enum name, e.g. `ARTIFACT_KIND_RULE_BUNDLE`
3. the version
4. the platform (`linux`, `windows`, `darwin`), or `""` for any
5. the arch (`amd64`, `arm64`), or `""` for any
6. the lowercase hex SHA-256 of the body

The agent accepts a signature for its own platform and arch, or for `""` in
either field. Software manifests (kind 7) keep their own domain and
packages (kind 6) are bound by the manifest. Golden vectors (also pinned by
`TestArtifactSigningBytesGolden`), body `{"id":"x"}`:

```
22:securityiq-artifact-v1
25:ARTIFACT_KIND_RULE_BUNDLE
12:2026.12.09.1
5:linux
5:amd64
64:5e2b92cc57ce618dfbb54844a31775e4b95c6fb552ee6bf5a068133c12d2ad90
```

```
22:securityiq-artifact-v1
29:ARTIFACT_KIND_QUERY_CATALOGUE
1:7
0:
0:
64:5e2b92cc57ce618dfbb54844a31775e4b95c6fb552ee6bf5a068133c12d2ad90
```

The control plane's signer (`wire/canonical.ts` `artifactSigningBytes`,
which encodes platform or arch `any` as `""`) was run with Node on 9 Dec 2026
against both vectors above and its own (`{"rules":[]}`): byte-identical
with the Go encoder. The server signs with the platform and arch the agent
asked for.

Because only the digest is signed, every kind is streamed to disk while
hashed; no artefact is held in memory to verify it.

**Rollback protection.** Pushed artefact versions must be dotted numeric
(`2026.12.09.1`, `1.4.0`). The agent refuses a version that is not newer
than the highest it ever installed for that kind (recorded in
`<kind>/.highest`, kept even when old version files are removed). The same
version again with the same SHA-256 answers `applied` ("already
installed"); with other content it is refused. At most one `not_before`
notice waits per kind; a newer one replaces it.

## Policy signature

`Policy.signature` is a command-key signature (Ed25519 or ES256) over the same
length-prefixed encoding: `securityiq-policy-v1`, `version`, the number of
sections, then for each section sorted by name: the name, then its raw JSON
bytes exactly as sent (base64-decoded).

## Keys

| Key | Holder | Use |
| --- | --- | --- |
| Device key (Ed25519) | Agent, in TPM / Secure Enclave / OS keystore | Request signatures; CSR |
| Device CA | Control plane, per tenant, in a KMS/HSM | Issues client certificates |
| Command key (ES256 P-256 in production; Ed25519 accepted) | Control plane, per tenant, in a KMS/HSM | Signs commands, policy and artefacts |

The command key never leaves the KMS in production. Development may use a
key file referenced by `AGENT_COMMAND_KEY_FILE`, refused when
`NODE_ENV=production`.

## Posture reports

The `posture` module delivers full posture reports (snapshot, every rule
result, summary) so server-side compliance and identity scoring keep
working. Its real-time signal is the `policy_drift` event, sent like every
other event.

**Route (security review SR-01, core round 6):**
`POST /api/v1/agent-control/posture`, an authenticated agent-control route
like every other: pinned CA, mTLS client certificate from enrolment and
request signature over the raw body. Body `{device_id, reports: Report[]}`
(unchanged from v1), answer `{accepted, message}`. The server takes the
tenant from the authenticated device and refuses a body whose `device_id`
is not that device. Agent: `controlplane.Client.ReportPosture`
(`controlplane.PostureReportPath`), wired in `cmd/agent/serve.go` through
`supervisor.UseReporter`.

The old `POST /api/v1/agent/report` took no credentials (SR-01) and is no
longer used by `serve`. Only the legacy `run` command still posts there,
and only over the pinned CA.

- Before enrolment there is no client certificate: reports stay queued in the
  supervisor spool (`<state>/spool`) and are delivered with the next sweep.
- A failed delivery leaves the report queued and sets `posture` to
  `degraded` ("delivery queued: ..."); the next successful sweep delivers
  the backlog and sets it `healthy` again.
- A deployment that terminates mTLS at a proxy routes this path like the
  rest of `/api/v1/agent-control/*`.
- `devcp` implements the route, so posture is visible in VM tests
  (`devcp posture`).

## Agent implementation

`agent/securityiq-agent/internal/controlplane` (client and message types) and
`internal/agent` (session loop, command verification and dispatch, policy,
event upload). `internal/agent/agent_e2e_test.go` runs the whole protocol
against a fake control plane over real mTLS and is the executable reference
for this document.

## Software packages (decision 4)

INSTALL_SOFTWARE carries only `softwareId`. The agent then fetches two
artefacts on demand, with `GET artifacts/{kind}/{softwareId}?platform=&arch=`:

| Kind | Body | Signature (`X-SecurityIQ-Artifact-Signature`) |
| --- | --- | --- |
| `ARTIFACT_KIND_SOFTWARE_MANIFEST` (7) | Manifest JSON, at most 64 KB: `id, platform, arch, format (msi\|msix\|pkg\|deb\|rpm), sha256, size, product{name,version,publisher}, uninstall{msi_product_code}` | **Required.** Command key over `"31:securityiq-software-manifest-v1\n" + len(body) + ":" + body + "\n"` (golden: body `{"id":"x"}` → `31:securityiq-software-manifest-v1\n10:{"id":"x"}\n`) |
| `ARTIFACT_KIND_SOFTWARE_PACKAGE` (6) | Package bytes, streamed; at most the agent's configured cap (`max_software_package_bytes`, default **2 GB**) and exactly the manifest's `size` | **Not required, not checked** (see below). A server may still send one; the agent ignores it, but a header that is not valid base64 is refused. |

The agent refuses the package unless the manifest signature verifies and
the manifest names the requested id, this platform and architecture, a
known format, a size within the cap, and a 64-hex SHA-256. MSI manifests
need a product code so the package can be removed later.

### Streamed download and verification (core round 4, 9 Dec 2026)

The package is never held in memory. `controlplane.Client.FetchArtifactTo`
streams the body through SHA-256 into a 0600 temporary file in the target
directory, writing at most the manifest's `size` (a longer body fails at
once). The file is renamed to
`<state>/artifacts/ARTIFACT_KIND_SOFTWARE_PACKAGE/<id>/package.<format>`
only when the byte count equals `size` and the digest equals `sha256`;
otherwise it is deleted. A download with no progress for 2 minutes is
abandoned. The verified file is reused while its hash still matches. Agent
memory stays flat (`TestSoftwarePackageStreamsWithFlatMemory`: a 50 MB
package grows the heap by a few MB).

Why the package needs no signature of its own:

- The command key signs the manifest, domain-separated, and the manifest
  carries `sha256` and `size`. SHA-256 is collision and second-preimage
  resistant, so bytes that hash to the signed digest are the bytes the
  signer approved. Manifest signature + streamed hash match is the same
  integrity guarantee as a signature over the bytes.
- A raw signature over the package could not be checked while streaming:
  Ed25519 (RFC 8032, pure) hashes the whole message twice, so the standard
  library needs it in memory; ES256 could be verified over a streamed
  SHA-256 digest, but supporting only one key type would split the fleet.
  Keeping it "for small packages only" would add a second path with no
  extra assurance, so it is dropped for kind 6 for every size.
- Every other artefact kind (rule bundles, YARA sets, catalogues, agent
  binaries) keeps its raw-bytes signature and its in-memory limit.

Kind 6 is never sent in an `UpdateNotice`; the agent refuses one.
Server-side changes (stream from the store, no package signing, 2 GB cap):
`docs/agent/proposals/core-streamed-packages.md`.

## Artefact upload (COLLECT_ARTEFACT)

A collected bundle is uploaded in chunks, bound to the command that produced
it. Every request carries the usual mTLS certificate and request signature;
for chunks the signature covers the raw chunk bytes.

```
POST artefact-uploads/{command_id}/chunks/{index}      (index from 0)
Content-Type: application/octet-stream
X-SecurityIQ-Upload-Total-Size: <bytes of the whole bundle>
X-SecurityIQ-Upload-Sha256:     <hex SHA-256 of the whole bundle>
X-SecurityIQ-Chunk-Sha256:      <hex SHA-256 of this chunk>
body: the chunk; every chunk except the last is exactly 4 MiB
→ 200 {"received": index, "next": index+1}
   (an identical chunk sent again also gets 200; retries are idempotent)
→ 409 if that chunk index already holds different bytes

GET artefact-uploads/{command_id}
→ 200 {"next": <first chunk the server does not hold>, "size": <declared>,
       "sha256": "<declared>", "complete": <bool>}  or 404 if none yet

POST artefact-uploads/{command_id}/complete
body {"chunks": n, "size": bytes, "sha256": "<hex>", "format": "securityiq.collect.bundle/v1"}
→ 200 {"artefact_ref": "<server id>"}
```

Server checks:

- The command belongs to the calling device and tenant, is a
  `COLLECT_ARTEFACT`, and is `accepted` or `succeeded`.
- There is one upload per command.
- The total size is at most 200 MiB by default, and a tenant can set it
  lower.
- There are at most ceil(size / 4 MiB) chunks.
- On `complete`, the size and SHA-256 must match the headers and the
  `sha256` in the command's final result output, when that has arrived.
- Chunks are accepted until the command's deadline plus 15 minutes.
  Incomplete uploads are deleted after 24 hours.

Retries:

- A rate-limited request gets `429` with `Retry-After` (seconds). The agent
  waits at least that long (at most 15 minutes) and resumes from `next`. Any
  other 4xx except 409 ends the upload.
- If `GET` reports a different size or SHA-256, the agent stops with a
  conflict before sending anything.
- A repeated `complete` with the same size and SHA-256 gets `200` and the same
  `artefact_ref`; different values get `409`.

The agent completes the command with its summary first, then uploads. It
resumes from `next` after a failure, and deletes the local bundle only once
it has an `artefact_ref`.

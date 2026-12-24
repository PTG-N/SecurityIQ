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
                  update_status: UpdateStatus[], command_key_sha256: string }
SessionResponse { messages: ServerMessage[], poll_after_seconds: number,
                  key_rotation?: KeyRotation }
```

Both are proto messages too (`SessionRequest`, `SessionResponse`,
`KeyRotation` in `agent.proto`); `TestSessionWireMatchesProto` keeps the
Go types and the proto in step. `command_key_sha256` and `key_rotation`
are described in "Command key rotation" below.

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
- A `CommandResult` is the device's own report and is **self-reported
  evidence** (security review SR-24): a compromised host can report
  `SUCCEEDED` for an isolation it did not apply. The server must store it
  as self-reported (not "authoritative", not confidence 1.0) and confirm
  containment from another source, such as missing heartbeats and network
  telemetry from other hosts, before treating it as verified. Results are
  not signed by the device beyond the request signature, which proves only
  that the enrolled key sent them.

### Heartbeat isolation

`Heartbeat.isolation` (proto `IsolationStatus`, field 9; core round 10,
proposal `local-stack-heartbeat-isolated.md`) is the isolation-owning
module's own report (`module.IsolationReporter`, implemented by `respond`):

```
heartbeat: { ..., isolated: bool,
             isolation?: { isolated: bool, since?: RFC 3339, method?: "wfp" | "netsh" | "nft" | "pf" } }
```

- `isolation.isolated` comes from respond's persisted isolation record: true
  exactly while an `ISOLATE_ENDPOINT` is in force and not released, also
  after an agent restart (the record is what respond re-applies at start).
  `since` is when that isolation took effect; `method` the mechanism that
  enforces it now (`wfp`, the Windows `netsh` fallback, Linux `nft`, macOS
  `pf`), absent when not isolated or not enforced since start (a failed
  re-apply; respond's module health then says why).
- The legacy `isolated` flag mirrors `isolation.isolated` when the report is
  present.
- `isolation` is **absent** when no module reports (older agents; respond not
  started). The server then stores `isolation_reported = false` and resolves
  isolation from the device's newest **succeeded** `ISOLATE_ENDPOINT` /
  `RELEASE_ISOLATION` command (`isolation_source: "commands"`); with the
  report it uses the report (`"heartbeat"`). One definition
  (`services/security-api/.../wire/isolation.ts`) serves the device list
  (`isolated`, `isolation`, the `isolated` state and filter), the fleet
  overview count, `GET admin/devices/:id` (`isolation`) and the
  revoke-while-isolated warning (`POST admin/devices/:id/revoke`:
  `last_reported_isolated`, `isolation`, `warning`).
- Like a command result, the report is self-reported (SR-24): it tells the
  console what the agent believes, not that containment is verified.
- The server ignores an unknown `method` and an unparsable `since` (stored as
  NULL), never guesses them.

## Signing keys: Ed25519 or P-256 (decision 8)

`EnrolResponse.command_public_key` is either a 32-byte raw Ed25519 key or a
DER SubjectPublicKeyInfo holding an ECDSA P-256 key. Every signature below
(commands, policy, artefacts) is then either a 64-byte Ed25519 signature, or
an ES256 signature: ECDSA P-256 over SHA-256 of the signed bytes, as the
64-byte `r||s` form that Azure Key Vault returns. **Only** that form is
accepted; ASN.1 DER is refused (security review SR-21). P-256 lets the key
stay inside a Key Vault Managed HSM. Agent: `internal/sigkey`.

**Low S (SR-21).** Both `(r, s)` and `(r, n - s)` verify. The agent
accepts either and does not require low S, on purpose:

- Key Vault returns whichever S its nonce gives, so about half of its
  signatures have a high S. Requiring low S would refuse them unless every
  signer normalised first, and the control plane does not yet.
- Nothing in the agent is keyed on signature bytes: commands are replayed
  by id, artefacts by kind and version, policy by version, rotations by
  `not_before`. A second valid form gains an attacker nothing.
- The agent normalises instead: `sigkey.PublicKey.Canonical` maps both
  forms to low S, and the agent stores only that form (artefact `.sig`
  files, the rotation record). Accepting either S is exactly what checking
  the normalised form accepts.

Servers should still normalise to low S (`s <= n/2`; otherwise replace `s`
with `n - s`). devcp does.

## Command key rotation (security review SR-22)

The command key learned at enrolment can be replaced without re-enrolment.
The contract below is fixed; the control plane implements the same text.

**Every session poll request** carries `command_key_sha256`: the lowercase
hex SHA-256 of the bytes of the command key the agent treats as current
(the encoding of `command_public_key`). Before any rotation that is the
enrolment key; once a rotation's `not_before` has passed, it is the new
key.

**A session poll response** may carry an optional `key_rotation`:

```
KeyRotation { new_public_key: base64,   // bytes for sigkey.Parse: 32-byte Ed25519 or DER P-256
              not_before: number,       // Unix seconds (a decimal string is also accepted)
              signature: base64 }
```

The signature is made by the agent's **current** command key over
length-prefixed fields, each `<decimal byte length>:<bytes>\n`, in this
order:

1. the literal `securityiq-key-rotation-v1`
2. `device_id`
3. the lowercase hex SHA-256 of the new key bytes (as sent in `new_public_key`)
4. `not_before` as a decimal string

The agent (`internal/agent/keyring.go`):

- verifies the signature with its current key only (never with a key that
  is merely inside a grace period);
- refuses a rotation whose `not_before` is less than or equal to the last
  accepted rotation's `not_before` (a replayed or older rotation). The
  exact rotation already accepted is a silent no-op, so the server may
  repeat it on every poll until the agent reports the new key;
- refuses a rotation to its current key, a `not_before` that is not a
  positive Unix time, and a key `sigkey.Parse` refuses;
- stores the accepted rotation durably in `<state>/command-key-rotation.json`
  (0600, written atomically; previous key, new key, `not_before`, device id
  and the signature in canonical form). On every load the file must pass
  the same trust checks as the other key files (`config.CheckPrivateFile`:
  a regular file, not a link, owned by the agent's account or the
  administrators, writable by nobody else) and its signature must verify.
  A record that fails is an error, never ignored: the agent does not fall
  back to the old key;
- before `not_before`, accepts only the old key;
- from `not_before`, for **24 hours**, accepts command, policy, artefact and
  software-manifest signatures from **either** key, and reports the new
  key in `command_key_sha256`;
- after those 24 hours, accepts only the new key.

"Time" here never goes backwards (security review 2, SR2-01). The agent
keeps a high-water mark in `<state>/command-key-clock.json`: the latest of
its own clock at every verification and successful session, and the
server-signed `issued_at` of every verified command. It decides with
`max(now, high-water mark)`. When it first reaches `not_before` it writes
`activated_at` into the rotation record, and from then on the new key stays
current. When it first reaches the end of the grace period it writes
`retired_at`, and from then on the old key is never accepted again. Moving
the device clock back does not bring the old key back, whether the agent is
running or restarted. A corrupt clock file is an error, as with the
rotation record. Policy documents carry no signed time, so they do not
move the mark.

One rotation is tracked at a time. A rotation accepted while the previous
one is still before its `not_before` replaces it (it must then be signed by
the old key, which is still current). A rotation accepted during a grace
period ends that grace period: the oldest key is dropped at once. A fresh
enrolment deletes any stored rotation; the enrolment key is the only trust
anchor.

**Golden vector** (also pinned by `TestKeyRotationSigningBytesGolden`):
device `DEV-0123456789ABCDEF`, `not_before` 1765195200, current key the
Ed25519 key with seed 32 × `0x07` (public key
`6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=`, so `command_key_sha256` =
`fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef43fb33e252ef7ff552263889`), new
key the Ed25519 public key with seed 32 × `0x08`
(`E5j2LG0aRXxRumpLXz29L2n8qTIWIY3ImX5Ba9F9k8o=`). Signed bytes:

```
26:securityiq-key-rotation-v1
20:DEV-0123456789ABCDEF
64:5c29b78f10a35a49a6231d08ee840a04bcc3a37a4f9d46df327dec56b8a9b7c9
10:1765195200
```

Ed25519 signature (deterministic):
`tL+fV4bx5S8iOHHjafR6iQ7MxWxQ2huVjE/4hkU/mYx79LZT6L7m1JvyQeCJkONry9+jPDBGt5wywIYLLlTsDQ==`.

The control plane's own vector (`wire/key-rotation.ts`,
`GOLDEN_KEY_ROTATION`; new key = the RFC 8032 test 1 Ed25519 public key
`d75a9801…f707511a`, `not_before` 1765281600) gives
`64:21fe31dfa154a261626bf854046fd2271b7bed4b6abe45aa58877ef47f9721b9` as the
key hash field; the agent pins it too
(`TestKeyRotationSigningBytesServerGolden`). Cross-checked on 10 Dec 2026
(core round 7) with Node 22: the server's `keyRotationSigningBytes` gives
the agent's vector above byte for byte, Node verifies the agent's Ed25519
signature over it, and `interop-key-rotation.ts` passes. The server sends
`not_before` as a decimal string (proto JSON int64); the agent accepts a
string or a number.

**Server side** (control-plane round 9,
`proposals/control-plane-key-rotation.md`): one active rotation per tenant,
started through `POST admin/command-key/rotations`; Key Vault creates a new
non-exportable HSM key. The server chooses the signing key per device:
the old key before `not_before`; during the grace period the new key only
for devices that report its hash; after the grace period nothing at all
for a device that never reported the new key, which must re-enrol.

**What the server does after the switch.** Things signed earlier and kept
by the agent were signed by the old key, so they stop verifying when the
grace period ends. Once a device reports the new key in
`command_key_sha256`, the server should, within the 24 hours:

- re-send the policy in force: same version, same sections, signed by the
  new key (the control plane re-signs a stored policy at delivery when its
  signature is by another key than the device's). The agent replaces the stored signature and does not re-apply
  the policy (`policy.Store.Accept`);
- re-send an `UpdateNotice` for each artefact kind installed on the device,
  same version and SHA-256. The agent sees the stored signature is not by
  the current key, downloads the artefact again and stores only the new
  signature (`applied`, "signature by the current command key stored").

An agent restarted after the grace period with an old-key policy ignores
it, announces an empty policy version in `hello`, and the server re-sends
the policy as usual.

devcp: `devcp rotate-key [-not-before +1m]` generates a new key of the same
type, sends the rotation on every poll until the device reports the new key,
signs with the new key from `not_before`, and re-sends the stored policy
when the device switches (`cmd/devcp/rotate.go`). It does not re-send
artefact notices; use `devcp update` again.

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
query catalogues, hash set, web categories) is signed over length-prefixed fields, each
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
| Device key (Ed25519) | Agent: today a 0600 file, sealed with DPAPI machine scope on Windows (`KEY_BACKEND_DPAPI_MACHINE`, SR-22); TPM / Secure Enclave later | Request signatures; CSR |
| Device CA | Control plane, per tenant, in a KMS/HSM | Issues client certificates |
| Command key (ES256 P-256 in production; Ed25519 accepted) | Control plane, per tenant, in a KMS/HSM | Signs commands, policy, artefacts and key rotations; rotated with a signed `key_rotation` (see "Command key rotation") |

`EnrolRequest.key_backend` says honestly where the device key lives
(SR-22): `KEY_BACKEND_SOFTWARE` for a plain 0600 file;
`KEY_BACKEND_DPAPI_MACHINE` (5, added 10 Dec 2026) on Windows, where the
file is sealed with DPAPI machine scope, which any process on the host can
unseal, so the file ACL is the real protection; `KEY_BACKEND_OS_KEYSTORE`,
`KEY_BACKEND_TPM2` and `KEY_BACKEND_SECURE_ENCLAVE` only for keys that
really live there (none today). A server that does not know value 5 must
score it like `SOFTWARE`.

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

## Network scanner (decision 14, 1b)

The scanner node (`cmd/scanner`, docs/agent/SCANNER.md) enrols with
`POST enrol` like an agent, using a single-use **scanner token** (an agent
enrolment token recorded in `network_scanner_token`). Its routes are
agent-control routes, so the same rules apply as to every agent call: the
mTLS proxy, the client certificate and the request signature
(`AgentRequestGuard`). Every route also requires a registered, active
scanner.

| Method and path | Request body | Response body | Notes |
| --- | --- | --- | --- |
| `POST scanner/register` | `{version, hostname, allow_ranges[], profiles[], icmp}` | `{scanner_id, name, status}` | First call after start. Refused (403) unless the device enrolled with a scanner token. Refused if revoked. |
| `POST scanner/heartbeat` | `{version, state: idle\|running, current_job?, allow_ranges[]}` | `{ok}` | Every poll interval. |
| `POST scanner/jobs/next` | `{}` | `{job: ScanJob \| null, poll_after_seconds}` | The next approved job whose window is open, signed now. The scope is checked again first: a retired range cancels the job. |
| `POST scanner/jobs/{id}/ack` | `{accepted, reason?}` | `{ok}` | The scanner's verdict: `running`, or `refused` with the reason. |
| `POST scanner/jobs/{id}/results` | `ScanResult` (at most 5 MiB) | `{accepted, status, findings, new_findings, resolved}` | Once per job, only from its scanner. Hosts and findings outside the job's approved ranges are dropped. |

`ScanJob` (all times Unix seconds, `signature` standard base64):

```
{ id: "nsj-<24 hex>", scanner_id, tenant_id, profile: "discovery" | "standard" | "tls-only" | "web",
  approval_ref: "approval:<job uuid>" | "schedule:<schedule uuid>",
  targets: [CIDR | address | host name], approved_ranges: [CIDR],
  rate: { max_probes_per_second, max_probes_per_host_per_second, max_concurrency },
  top_ports, allow_anonymous_ftp, issued_at, expires_at, not_before, not_after, signature }
```

`expires_at` is `min(not_after, issued_at + 15 min)`: the job must be
started soon after dispatch.

`ScanResult`:

```
{ job_id, status: "completed" | "partial" | "failed", detail?, profile,
  started_at, finished_at, hosts_tried, icmp, refused[],
  hosts: [{ address, name?, alive, method, ports: [{ port, proto, service?, product?, version?, cpe?, banner?, tls? }] }],
  findings: [{ host, port?, type, check_id, title, severity, service?, cpe?, evidence?, remediation? }],
  probes: { count, refused_scope, sha256 } }
```

### Scan job signature

The command key (Ed25519, or ES256 `r||s`; the device's key as for
artefacts, `signerForDevice`) signs length-prefixed fields, each
`<decimal byte length>:<bytes>\n`, in this order:

1. the literal `securityiq-scan-job-v1`
2. `id`
3. `scanner_id`
4. `tenant_id`
5. `profile`
6. `approval_ref`
7. `issued_at`
8. `expires_at`
9. `not_before`
10. `not_after`
11. `rate.max_probes_per_second`
12. `rate.max_probes_per_host_per_second`
13. `rate.max_concurrency`
14. `top_ports`
15. `allow_anonymous_ftp`, as `true` or `false`
16. the number of `approved_ranges`, then each range, sorted by byte order
17. the number of `targets`, then each target, sorted by byte order

Every number is decimal. `securityiq-scan-job-v1` is in the server's
`SIGNING_DOMAINS`, so the command key signs it and still signs nothing
without a domain.

**Golden vector** (pinned by `TestScanJobSigningBytesGolden` in Go and
`scan-job.spec.ts` in the control plane): id `nsj-0001`, scanner
`DEV-0123456789ABCDEF`, tenant `11111111-2222-4333-8444-555555555555`,
profile `standard`, approval `approval:9f1c`, issued 1765195200,
expires 1765198800, window 1765195200 to 1765209600, rates 200/20/64,
top ports 100, no anonymous FTP, range `10.20.0.0/24`, targets
`10.20.0.17` and `10.20.0.0/28`. Signed bytes:

```
22:securityiq-scan-job-v1
8:nsj-0001
20:DEV-0123456789ABCDEF
36:11111111-2222-4333-8444-555555555555
8:standard
13:approval:9f1c
10:1765195200
10:1765198800
10:1765195200
10:1765209600
3:200
2:20
2:64
3:100
5:false
1:1
12:10.20.0.0/24
1:2
12:10.20.0.0/28
10:10.20.0.17
```

Ed25519 signature with the seed 32 × `0x07` (deterministic):
`KbBz8ghSs55BKeSt3t+8gwwmMlV7qNAPe9bYEiqvuthEVAYdWAxYOfVaIub+UkJYYZsVj2ysj+A5YArBo0j1Bw==`.
Go and Node give the same bytes and the same signature. The local pilot
signs with ES256 (P-256), which the CI run proves end to end.

## User sign-in for private access (lane idp)

`docs/agent/IDENTITY.md` section 8. Three agent calls, authenticated like
every other agent call (client certificate + request signature), JSON:

| Path (`/api/v1/agent-control/…`) | Request | Answer |
| --- | --- | --- |
| `access-user/start` | `{code_challenge, state, redirect_uri}`: PKCE S256 challenge (43 base64url characters), `state` 16–128 base64url characters, a loopback `redirect_uri` (`module.ValidLoopbackRedirect`) | `{request_id, signin_url, expires_at}`; the request lives 10 minutes |
| `access-user/redeem` | `{request_id, code, code_verifier}` | `{ticket, ticket_id, user, mfa, expires_at}`; 403 for any refusal (unknown, expired or used request or code, other device or certificate, PKCE mismatch) |
| `access-user/logout` | `{ticket_id}` | `{revoked}`; only the device's own tickets |

The browser leg (`GET /auth/device-login?request=<id>` → identity provider
→ `/auth/callback`) ends with a redirect to
`<redirect_uri>?code=<one-time code>&state=<state>` or
`<redirect_uri>?error=<code>&state=<state>`. The code lives 2 minutes.
The ticket is sent to gateways on every tunnel stream in
`X-Siq-Access-Ticket`; the gateway's signed access policy lists the
SHA-256 of each live ticket under its device (`ZTNA-SWG-DESIGN.md` 3.2,
format v2).

## BitLocker key escrow (decision 17, lane bitransom)

`docs/agent/BITLOCKER-RANSOMWARE.md` 2.3. One agent call, authenticated like
every other (client certificate + request signature), JSON with base64
`bytes` (proto `BitLockerEscrowRequest` / `BitLockerEscrowAck`):

| Path (`/api/v1/agent-control/…`) | Request | Answer |
| --- | --- | --- |
| `bitlocker/escrow` | `{device_id, command_id, volume, protector_id, key_id, ephemeral_public_key, nonce, ciphertext}` | `{stored, escrow_id, fingerprint}` |

The server refuses (`403`) a `device_id` other than the authenticated
device's, a `command_id` that is not an open `ESCROW_BITLOCKER_KEY`,
`ROTATE_BITLOCKER_KEY` or `ENABLE_BITLOCKER` of that device, an unknown
`key_id`, and a message that does not open. The body is at most 8 KiB, is
never logged, and never enters the event pipeline. The agent compares
`fingerprint` with its own (`escrow.Fingerprint`) and treats a mismatch or
`stored: false` as a failed escrow.

Sealing: an ephemeral P-256 key; `ECDH(ephemeral, escrow key)`;
`HKDF-SHA256(salt = ephemeral public key ‖ escrow public key (both
uncompressed points), info = "securityiq-bitlocker-escrow/v1", 64 bytes)` →
AES-256-GCM key (first 32) and MAC key (last 32); AES-256-GCM with a random
12-byte nonce over the JSON `{"protector_id","recovery_password"}`;
additional data = for each of `"securityiq-bitlocker-escrow/v1"`,
`device_id`, `command_id`, `volume`, `protector_id`, `key_id`: a big-endian
uint16 length then the bytes. `fingerprint = HMAC-SHA256(MAC key,
protector_id ‖ 0x00 ‖ recovery_password)`.

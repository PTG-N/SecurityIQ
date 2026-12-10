# Control plane: command-key rotation (SR-22) — server side

Status: **implemented on `lane/control-plane` (round 9, 10 Dec 2026)**.

**Core triage (round 7, 10 Dec 2026):** no contract change needed; the
agent matches. 1: the agent reports the OLD key hash until `not_before`
(`commandKeys.currentAt`). 2: recorded in WIRE.md ("Server side"). 3: the
server golden vector is pinned in Go
(`TestKeyRotationSigningBytesServerGolden`), and the agent's own vector
was checked with Node against `keyRotationSigningBytes`: byte-identical,
and Node verifies the agent's Ed25519 signature. The agent accepts
`not_before` as a decimal string or a number. Left for the control-plane
lane: point `interop-key-rotation.ts` at `agent.KeyRotationSigningBytes`
instead of the template (it now prints the expected WARN), and re-send
`UpdateNotice`s for installed artefacts once a device reports the new key
(WIRE.md "What the server does after the switch"), or the agent's stored
artefact signatures stop verifying when the grace period ends.
Contract fixed by the architect; the core lane implements the agent side in
parallel. This note asks the core lane for no contract change. It records
what the server does, so WIRE.md can describe both halves; the points under
"For the core lane" are what WIRE.md should state.

## Wire (as fixed)

- `SessionResponse.key_rotation` (optional):
  `{ "new_public_key": base64, "not_before": "<unix seconds>", "signature": base64 }`.
  The server sends `not_before` as a decimal string (proto JSON int64).
- Signing bytes, signed by the device's CURRENT command key: length-prefixed
  `securityiq-key-rotation-v1`, device_id, lowercase hex SHA-256 of the new
  key bytes, not_before (decimal).
  Golden vector (`wire/key-rotation.ts`): device `DEV-0123456789ABCDEF`, new
  key = RFC 8032 test 1 public key
  `d75a9801…f707511a`, not_before `1765281600` →

  ```
  26:securityiq-key-rotation-v1\n20:DEV-0123456789ABCDEF\n
  64:21fe31dfa154a261626bf854046fd2271b7bed4b6abe45aa58877ef47f9721b9\n10:1765281600\n
  ```
- `SessionRequest.command_key_sha256`: lowercase hex SHA-256 of the key the
  agent treats as current (the server accepts upper case and ignores anything
  that is not 64 hex characters).

## Server behaviour

- `POST /api/v1/agent-control/admin/command-key/rotations` (needs
  `config:write` AND `endpoint:agent_manage`; audited
  `agent.command_key_rotation_started`), body optional
  `not_before_in_seconds` (60 s – 30 days; default
  `AGENT_KEY_ROTATION_LEAD_SECONDS`, 1 h). One active rotation per tenant
  (advisory lock + partial unique index; 409 otherwise). `GET` on the same
  path lists rotations and, for the active one, how many devices report the
  new key.
- New key: Key Vault → a NEW non-exportable EC-HSM P-256 key named
  `<tenant command key>-r<suffix>` (a new name rather than a new version, so
  replicas that read "latest" of the tenant key never switch early; needs
  `keys/create`). File provider (dev only) → a generated key of the same
  algorithm under `AGENT_COMMAND_KEY_ROTATION_DIR/<tenant>/<uuid>.pem`. The
  deprecated wrapped provider cannot rotate (501).
- Stored (`agent_command_key_rotation`, forced RLS): old/new key refs, their
  SHA-256, the new public key, not_before, grace end (= not_before + 24 h),
  state `active` → `completed`. Per device (`agent_device_command_key`): the
  last reported hash, the cached signed notice, the re-enrolment flag.
- Per-device signing (`chooseDeviceKey`, used for commands, policy,
  artefacts, manifests):
  - before not_before: old key for every device;
  - not_before … +24 h: new key only for devices reporting its hash, old key
    for the rest;
  - from +24 h: new key for devices reporting it; nothing for the rest (they
    are flagged for re-enrolment by the minute sweep, which also marks the
    rotation completed — old key retired — and audits
    `agent.command_key_reenrolment_required` and `agent.command_key_retired`).
  - A command signed with the old key expires no later than the grace end.
  - A policy is re-signed at delivery when its stored signature is by another
    key than the device's.
- `key_rotation` is sent on every poll from a device that does not report
  the new key, until the grace period ends; it is signed once per device and
  rotation, then reused.
- Enrolment pins the tenant key as of now (the new key from not_before) and
  records it as the device's key; re-enrolment clears the flag.

## For the core lane

1. Before not_before the server signs only with the old key even if the agent
   already reports the new hash; the agent should keep reporting the OLD hash
   until not_before (the key it "treats as current").
2. After not_before + 24 h a device that never reported the new key gets
   nothing signed (403 on artefacts, no policy, commands refused). Its only
   way back is re-enrolment.
3. Please mirror the golden vector above in the agent's tests; the
   control-plane interop (`__selfcheck__/interop-key-rotation.ts`) will then
   be pointed at the agent's own encoding.

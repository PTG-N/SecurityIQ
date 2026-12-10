# Control plane: re-sign held items after a command-key switch (SR-22)

Status: **implemented on `lane/control-plane` (round 10, 10 Dec 2026)**.
No contract change is needed. The last section asks the core lane for three
optional agent improvements.

## What the server does

WIRE.md ("What the server does after the switch") asks the server to re-send
the policy in force and an `UpdateNotice` for each installed artefact, signed
by the new key at the same version, within the 24 hours. Without that, the
agent's stored signatures stop verifying when the grace period ends.

1. **Queue** (`AgentKeyResignService.queueOnSwitch`, called from the session
   before `command_key_sha256` is stored). When a poll reports the active
   rotation's new key, during `[not_before, not_before + 24 h)`, and the
   device's previous report was not already that key, the server inserts one
   job per (tenant, device, rotation) into `agent_key_resign` with
   `ON CONFLICT DO NOTHING`. A device that enrolled on the new key gets no job.
2. **Spread.** The job is due at `switched_at + f × min(spread, grace left −
   4 h)`. `f` is a SHA-256 fraction of rotation and device, and spread is
   `AGENT_KEY_RESIGN_SPREAD_SECONDS`, default 6 h. For 10,000 devices that
   switch in the same minute, about 28 jobs start per minute, and no minute
   had more than 70 in the spec. On top of that, a per-tenant token bucket
   (`AGENT_KEY_RESIGN_PER_MINUTE`, default 120 per instance) caps job starts.
   The session checks for re-sign work once per poll, not on every check
   while the long poll is held.
3. **Plan** (`planResign`, at the first due poll):
   - the policy version the device applied;
   - per pushed kind, the version the device holds. This is the new
     `agent_heartbeat.artifacts_held`: the last `applied` (or `downloaded`,
     for a staged agent binary) version, which a failed install never lowers.
     The migration backfills it from `update_status`.
   - the SHA-256 of the build the device was announced: the arch-`any`
     build for its platform, else `any-any`, the same rule as
     `selectUpdateNotices`.

   A staged agent binary that the agent already runs is skipped, and so is a
   version that has no release.
4. **Deliver** (`resignMessages`, on the device's own poll):
   - **Policy.** The same version and sections, signed by the device's key.
     `AgentPolicyService` caches one re-signature per tenant, version and
     key. The agent replaces the stored signature and sends no ack
     (`policy.Store.Accept` returns `ErrStale`), so the server sends it twice,
     30 minutes apart, and then counts it as sent.
   - **Artefacts.** One `UpdateNotice` per held artefact, with the same
     version and SHA-256. It is repeated every 10 minutes without a
     confirming status, at most 4 times, and then marked `unconfirmed`.
   - Nothing is sent twice in one response: if the normal path already sends
     a newer policy or notice, the re-sign skips it.
5. **Confirm** (`applyResignStatus`). An artefact counts as confirmed when
   the agent reports `applied` for that version, unless the detail says "the
   server sent no signature by the current command key". It counts as
   superseded when the agent reports a newer version applied.
6. **Finish, audited.**
   - `agent.command_key_resign_completed` (one row per device, with the
     plan's summary) once every part is terminal.
   - `agent.command_key_resign_abandoned` when the device stops reporting the
     rotated key (for example, it re-enrolled) or when the grace period ends
     first. The second case is caught by a minute sweep, which writes one row
     per tenant.

   A finished job is immutable (trigger). `GET admin/command-key/rotations`
   shows `resignQueued`, `resignInProgress`, `resignDone` and
   `resignAbandoned`.

## Tests

- **Specs:** `wire/key-resign.spec.ts`, `agent-key-resign.spec.ts` and
  `agent-session.service.spec.ts`.
- **Postgres self-check:** the new SQL, run as `securityiq_app`.
- **Go interop** (`__selfcheck__/interop-key-resign.ts`):
  1. The real agent, with `Config.KeyClock` injected, takes the rotation and
     switches.
  2. Before the re-sign, nothing it stored verifies with the new key alone.
  3. After the spread job runs and the clock passes not_before + 24 h, and
     after an agent restart, the policy and both artefacts verify with the new
     key alone.
  4. With the re-sign disabled, the interop fails.

## Limits (honest)

- The re-sign can only rely on what the device reported. A device that
  installed an artefact before `artifacts_held` existed, and whose latest
  status for that kind is a failure, has no recorded held version. That
  artefact is not re-sent, and it stops verifying after the grace period
  until a newer release is published.
- The agent sends no ack for a re-signed policy, so "sent twice" is the best
  the server can know. If both responses are lost, a restart after the grace
  period recovers: the agent announces an empty policy version, and the
  server re-sends.
- A device that switches less than 4 hours before the grace end starts at
  once. One that switches in its last minutes may still not finish. The job
  is then abandoned (audited), and the device keeps only what was re-signed.

## Optional asks for the core lane (agent)

1. **Acknowledge a re-signed policy.** Send `policy_ack` with no module
   errors when `Accept` replaces only the signature. The server could then
   stop after one confirmed send.
2. **Fetch only the signature.** On a same-version re-sign, the agent
   downloads the whole artefact again only to get the header: up to 200 MB
   for a staged agent binary, 50 MB for a YARA set. A signature-only request
   would cut that traffic. That needs a contract change (for example
   `GET artifacts/{kind}/{version}?signature_only=1` returning 204 with the
   header).
3. **A stable signal instead of detail text.** The server tells "re-signed"
   apart from "the server sent no signature by the current command key" by
   matching detail text. A distinct state or a machine-readable code would be
   sturdier.
4. **Update STATUS.md and WIRE.md:** the server now re-sends both the policy
   and the artefact notices after the switch. devcp still re-sends only the
   policy.

# Proposal: automatic quarantine of malicious files

**Status (core round 6, 10 Dec 2026):** DECISION NEEDED from the architect, NOT APPLIED. Automatic quarantine is a device change outside a command handler (CLAUDE.md rule 7) and bypasses the decision gates that `QUARANTINE_FILE` (`NeedsApproval`) goes through today, so it needs a written decision in `docs/agent/decisions/` like decision 1 before any lane builds it. The core lane has added nothing: no `respond.auto_quarantine` key, no catalogue change. Until then detections only carry `raw_event.recommended_action`.

Lane: prevent · Status: proposed (decision needed) · Needs: the architect (a decision under CLAUDE.md rule 7, like decision 1), the respond lanes (Windows, Linux, macOS), and the control-plane lane.

## Today

- **`prevent` detects only.** A malicious verdict emits a `detection`
  event with the file path and SHA-256. Since round 4 the event also
  carries `raw_event.recommended_action`:

  ```json
  { "type": "QUARANTINE_FILE", "params": { "path": "<file on disk>", "sha256": "<64 hex>" } }
  ```

  For a finding inside an archive, the path is the archive on disk.
- **`QUARANTINE_FILE` needs approval** (`NeedsApproval: true` in
  `internal/command/command.go`). It reaches `respond` only after the
  decision gates. `respond` has no policy key for automatic quarantine.
- **The gap against ClamAV.** ClamAV quarantines at once (`--move`). With
  us a file stays in place until someone approves the command.

## Proposed decision

Allow `respond` to quarantine a file automatically when it receives a
`detection` from `prevent`, under these conditions:

- **Off by default.** A new `respond.auto_quarantine` policy key, enabled
  per device group.
- **Only these verdicts:**
  - `malicious` from a block-listed hash;
  - or a rule whose severity is `critical`.

  `high` stays manual. Heuristics (`SIQ.Heuristics.*`) never qualify.
- **The file must be unchanged.** `respond` re-hashes the file and acts
  only if the SHA-256 still equals the detection's. This closes the gap
  between detection and action.
- **Never quarantined:**
  - protected system paths;
  - the agent's own files;
  - anything allow-listed (prevent already guarantees this).
- **Size cap.** The existing `quarantine_max_bytes` applies.
- **Auditable.** Every automatic action emits a `response_action` event
  with `trigger: "auto_quarantine"` and the detection's event id.
- **Reversible.** `RESTORE_FILE` works as it does today, with approval.

## How it would be wired

1. **Core.** Let `respond` observe `detection` events from `prevent`
   (`module.EventObserver`, as `prevent` already does for file events).
2. **respond.** Handle the event like an internally issued
   `QUARANTINE_FILE`, with the checks above.
3. **control-plane.** Show the automatic action in the case timeline. The
   approval queue is not needed for it.

## Alternative

Keep detection-only and have the console auto-approve
`recommended_action` for chosen device groups. This needs no agent change,
but quarantine then waits for a server round trip, and does not happen at
all while the device is offline.

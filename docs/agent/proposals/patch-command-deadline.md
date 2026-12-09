# Proposal (patch lane): long-running commands

**Status (core round 6, 9 Dec 2026):** SUPERSEDED by decision 3 (`docs/agent/decisions/2026-12-09-decisions-1-4-8-9.md`). Option 1 was taken: `command.Accepted` / proto `COMMAND_STATUS_ACCEPTED`, and the final result arrives through `module.Runtime.CompleteCommand` with the same command id (WIRE.md "Long-running commands", 24 h server deadline for `INSTALL_PATCHES`). The patch module returns `accepted` (`patch/patch.go`). Original text kept below.

## Problem

`internal/agent` runs every command under `CommandDeadline` (default
5 minutes). A Windows cumulative update or an apt/dnf transaction often
takes 10–60 minutes. Cancelling it at 5 minutes would kill `msiexec`,
`dpkg` or `rpm` mid-transaction and can leave the OS broken.

## What the patch module does today (no contract change)

- The install runs on the module's own context with the policy's
  `install_timeout_minutes` (10–480), never on the command context.
- `Execute` waits until 5 s before the command deadline. If the install is
  still running it returns `failed` with
  `output.state = "running"` and detail "install is still running past the
  command deadline; its outcome will arrive as a patch_status event with
  this command_id".
- When the install finishes, a `patch_status` event (`raw.kind = "install"`,
  `command_id` set) carries the real per-id outcomes.
- While it runs, a rescheduled `INSTALL_PATCHES` is refused with
  `output.reason = "busy"`, so a retry cannot start a second transaction.

Reporting `failed` for work that may still succeed is misleading for the
server's retry logic.

## Proposal

Either (preferred first):

1. Add `command.Accepted Status = "accepted"` (proto
   `COMMAND_STATUS_ACCEPTED`): "verified and started; the final outcome
   follows as an event carrying this command_id". The server treats it as
   non-terminal and does not reschedule; it closes the command when the
   matching `patch_status` (`kind: install`) arrives, or marks it failed
   after `expires_at + install_timeout`.
2. Or a per-type deadline in the command spec (`Spec.MaxRuntime`, e.g.
   8 h for `INSTALL_PATCHES`) used by `internal/agent` instead of
   `CommandDeadline`, with the result sent when the module returns. This
   keeps a command slot (`a.sem`) busy for the whole install.

With option 1 the patch module would return `accepted` where it now returns
`failed` + `state: running`; nothing else changes.

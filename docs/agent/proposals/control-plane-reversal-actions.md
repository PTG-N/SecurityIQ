# Proposal (control-plane lane): reversals as gated response actions

**Status:** proposed, 10 Dec 2026 (control-plane round 11). Needs the owner of
`services/security-api/src/modules/response/` (action catalogue, decision
gates) and the architect.

## Problem found on the pilot walk-through

The agent catalogue (`internal/command/command.go`) has a reversal for every
reversible response command: `RELEASE_ISOLATION`, `UNBLOCK_HASH`,
`UNBLOCK_PROCESS`, `RESTORE_FILE`. The server's response catalogue
(`modules/response/action-catalogue.ts`) has none of them, and
`response_action_type_ck` refuses them. `AgentCommandService.issue()` only
signs an approval-needing command bound to a passed gate evaluation of a
response action of the **same type**, so before round 11 nothing on the
server could issue a reversal: an isolated pilot device could only be
released by hand on the device.

## What round 11 did (interim, inside this lane)

`POST /api/v1/agent-control/admin/devices/:deviceId/reversals`
(`response:execute`, a reason required; `wire/reversal.ts`) issues the
reversal of **one earlier gate-approved response action** that reached the
device through the agent:

- parameters come from the original command (never from the caller);
  `RESTORE_FILE` takes the `quarantineId` the agent reported;
- the command carries the original's `approval_ref` (the passed gate
  evaluation that authorised the change being undone);
- at most one open or succeeded reversal per original; refused when a newer
  delivered command of the same type (and hash or process name) supersedes
  the original, when the original never reached the device or the agent
  refused it, and when the agent cannot take the reversal now;
- audited as `agent.reversal_issued` with the reason.

Undoing a containment restores the state the gates protected before; it is
not itself containment. Still, it bypasses the eight gates, and it is not a
response action, so it does not appear in the response views.

## Proposed

1. Add the four reversals to `ACTION_CATALOGUE` as `edr_delegate`,
   `reversible: false`, `blastRadius: 'device'`, `maxAutomationLevel:
   'one_click_approve'`, each with a `reverses` field naming the original
   type and a required parameter `originalActionKey`.
2. A new additive migration widening `response_action_type_ck` (this lane).
3. `dispatchResponseAction` resolves the agent parameters from the original
   action (as `planReversal` does today) and issues with the reversal's own
   gate approval.
4. Then the admin route either goes away or requires a passed gate
   evaluation of such a reversal action, like every other approval-needing
   command.

Until then the interim route stays the only server path to release
isolation; `docs/agent/DEPLOY-SERVER.md` documents it for the pilot.

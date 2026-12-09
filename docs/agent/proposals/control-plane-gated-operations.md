# Proposal (control-plane lane): decision-gate approvals for gated agent operations

**For:** the response layer owner (`services/security-api/src/modules/response/`)
and the architect. **Status:** applied (approved 9 Dec 2026 by the programme
owner; implemented by the control-plane lane, round 4). See "Applied" below.

## Today (implemented, round 3)

Decision 4 says `INSTALL_SOFTWARE` and `UNINSTALL_SOFTWARE` need
decision-gate approval. They are **not** `edr_delegate` response actions, and
neither are `INSTALL_PATCHES` and `COLLECT_ARTEFACT`, which also need
approval. The control plane calls these four *gated operations*
(`AGENT_GATED_OPERATIONS` in `wire/catalogue.ts`) and issues them only
through `AgentCommandService.issueGatedOperation`
(`POST /api/v1/agent-control/admin/devices/:deviceId/gated-commands`,
capability `agent_command:issue`). The `approval_ref` must be:

- a **passed** `decision_gate_evaluation` in the tenant,
- of a `response_action` whose `action_type` **equals the command type** and
  whose target is **this device** (`target_type = 'endpoint'`,
  `target_id = device id`),
- with **no failed gate** in the same evaluation batch.

An approval for anything else (another type, another device, a partly failed
evaluation) never authorises the command. The command row is linked to that
response action, so the agent's final result (including `accepted` and the
24-hour deadline of decision 3) settles it.

`INSTALL_SOFTWARE` is also refused unless the artefact store can serve a
valid signed manifest and a matching package for the device's platform.

## Gap

`response_action.action_type` is constrained to the server `ACTION_CATALOGUE`
(migration `1735780000000-ResponseModes`), which has no entry for these four
types. So no gate evaluation for them can exist yet, and every gated operation
is refused. That is the safe default, not a working feature.

## Proposed (response layer)

1. Add `INSTALL_SOFTWARE`, `UNINSTALL_SOFTWARE`, `INSTALL_PATCHES` and
   `COLLECT_ARTEFACT` to `ACTION_CATALOGUE` with a new execution mode, e.g.
   `agent_operation` (not `edr_delegate`: they are not containment), blast
   radius `device`, `maxAutomationLevel: 'one_click_approve'`, and parameters
   `softwareId` / `patchIds` / `artefactId` (catalogue ids only).
2. Widen the `action_type` and `mode` CHECKs in a new additive migration.
3. In `DispatcherService`, route mode `agent_operation` to
   `AgentCommandService.issueGatedOperation` with the final gate evaluation
   id, exactly as decision 7 does for `edr_delegate`.

No change to the agent or the wire contract is needed.

## Applied (round 4)

- `ACTION_CATALOGUE` has the four types with mode `agent_operation`,
  capability `response:execute`, blast radius `device`, ceiling
  `one_click_approve`, all **irreversible** (so the reversibility gate always
  demands a human approval and refuses pre-authorised or automatic runs), and
  parameters `softwareId` / `patchIds` / `artefactId` of the new parameter
  types `catalog_id` / `catalog_id_list` (the agent's regex).
- Migration `1735900000000-ResponseAgentOperations` widens the
  `response_action` `action_type` and `mode` CHECKs (additive).
- `DispatcherService` `case 'agent_operation'` calls
  `AgentCommandService.dispatchGatedOperation`, which requires an enrolled
  agent whose `software` / `patch` / `collect` module is healthy and declares
  the command, then issues through `issue` (the gated-approval rules above
  still apply) with the gate evaluation id and the action link. Every other
  case returns "approved and recorded but has NOT been enforced".
- The agent's final result after `accepted` settles the action to completed
  or failed (decision 3), as for `edr_delegate`.
- No agent module claims `COLLECT_ARTEFACT` yet, so it is approved but not
  enforced until one named `collect` does.

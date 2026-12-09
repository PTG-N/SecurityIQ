# Proposal (control-plane lane): decision-gate approvals for gated agent operations

**For:** the response layer owner (`services/security-api/src/modules/response/`)
and the architect. **Status:** proposed. The control-plane side is
implemented and fails closed until this lands.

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

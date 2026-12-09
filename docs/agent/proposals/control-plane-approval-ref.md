# Proposal (control-plane lane): pass the approving gate evaluation to the dispatcher

**Status:** applied by the control-plane lane on 9 Dec 2026 (round 2, decision 7).
`ResponseService.execute()` passes `{ approvalRef: <final gate evaluation id>, manager }`
to `DispatcherService.dispatch(action, ctx?)`, which hands it to
`AgentCommandService.dispatchResponseAction(action, ctx?)`. An explicit
reference must be a **passed evaluation of that same response action** in the
tenant (`response_action_id` is checked too); if it is not, the command is
refused and the "most recent batch" inference is NOT used as a fallback. The
inference remains only for callers that pass no context. Specs:
`agent-command.service.spec.ts` ("explicit approval reference"),
`dispatcher-agent.spec.ts`; Postgres e2e: `agent-control.e2e.spec.ts`.
**Touches:** `services/security-api/src/modules/response/response.service.ts`
and `dispatcher.service.ts` (signature of `dispatch`).

## Today

WIRE.md: "`approval_ref` is the `decision_gate_evaluation` id". The dispatcher
receives only the `ResponseAction`, so `AgentCommandService.approvalRefFor()`
re-reads `decision_gate_evaluation` for the action, takes the most recent
batch (one row per gate, sharing the transaction timestamp), requires every
gate in it to have passed, and uses the id of the `owner_review` row (the last
gate `evaluateDecisionGates` runs). It reads through the request's
tenant-bound EntityManager, so it sees the rows `ResponseService.execute()`
wrote moments earlier in the same transaction. `issue()` then re-checks that
the id is a passed evaluation in the tenant before signing.

## Proposed

Make the binding explicit rather than inferred:

```ts
// response.service.ts — execute()
const evaluations = [];
for (const result of decision.results) {
  evaluations.push(await manager.save(DecisionGateEvaluation, manager.create(...)));
}
...
const dispatch = await this.dispatcher.dispatch(action, {
  approvalRef: evaluations[evaluations.length - 1].id,   // the final gate
  manager,
});

// dispatcher.service.ts
async dispatch(action: ResponseAction, ctx?: { approvalRef?: string; manager?: EntityManager })
```

`AgentCommandService.dispatchResponseAction(action, ctx)` would then use
`ctx.approvalRef` and `ctx.manager` when present and fall back to today's
lookup otherwise. Purely additive; existing callers and specs are unaffected.

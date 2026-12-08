# Proposal (control-plane lane): pass the approving gate evaluation to the dispatcher

**Status:** proposed; a working interim is in place.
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

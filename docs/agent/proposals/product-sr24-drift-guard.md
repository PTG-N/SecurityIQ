# Proposal (product lane): repoint the SR-24 source drift guard

Lane: product · 14 Dec 2026 · Needs: control-plane lane.

Decision 13 removed `services/security-api/src/modules/connectors/` (the
open-source connector module). `agent-command.service.spec.ts`
("SR-24: no score or gate reads the self-reported row…") reads
`modules/connectors/normalizer.service.ts` to check that D1 identity
rescoring selects evidence with `subject_type = 'endpoint'` only.

The product lane kept a stub at that path (one exported SQL constant, imported
by nothing) so the guard stays green. Nothing rescored identity from
connector evidence any more; identity confidence comes from the agent's
posture reports (`agent-posture.service.ts`).

Ask: point the guard at the code that rescoring now uses (or drop that
assertion), then delete `modules/connectors/normalizer.service.ts`.

Also for the control-plane lane: `DispatcherService`'s first constructor
parameter is now a retired placeholder (`RETIRED_CONNECTOR_SLOT`), kept so
`agent-control.e2e.spec.ts`, which constructs the dispatcher positionally,
compiles unchanged. When convenient, drop the first argument there and the
product lane will remove the slot.

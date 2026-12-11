# Proposal (local-stack lane): the agent reports isolation in its heartbeat

Status: proposed, 11 Dec 2026. For the core lane (contract: module interface
and `internal/agent`). **Applied by core round 10 (11 Dec 2026)**: a
dedicated `heartbeat.isolation { isolated, since, method }` (proto
`IsolationStatus`, field 9) from `module.IsolationReporter`, implemented by
respond from its persisted record; the server stores it (migration
1736000000000) and falls back to command history for agents that do not
report it. See WIRE.md "Heartbeat isolation" and CONTRACTS.md "Modules".

## Finding

The local pilot CI (`.github/workflows/local-pilot.yml`) isolates a real Linux
agent through the response flow. `ISOLATE_ENDPOINT` succeeds and the device is
isolated (other hosts unreachable, the proxy still reachable), but
`GET /api/v1/agent-control/admin/devices/:id` keeps `heartbeat.isolated: false`.

`controlplane.Heartbeat.Isolated` exists on the wire
(`internal/controlplane/wire.go`) and the server stores it
(`agent-session.service.ts`: `hb.isolated = b.isolated === true`), but
`Agent.buildSession` (`internal/agent/agent.go`) never sets it. So:

- the console's **Isolated** state and banner never show
  (`deviceStates`, device page);
- `POST devices/:id/revoke` never warns that a revoked device stays isolated
  (`last_reported_isolated` is always false), which is the safety warning
  DEPLOY-SERVER.md section 11.7 relies on;
- the fleet overview's isolated count is always 0.

## Proposal

1. Optional module interface, e.g. `module.IsolationReporter { Isolated() bool }`,
   implemented by `respond` from its persisted isolation record
   (`isolation_state.go`: the record exists exactly while isolation is meant
   to be in force).
2. `buildSession` sets `Heartbeat.Isolated` to true when any registered module
   implementing it reports true.
3. Test with `moduletest.Runtime`: isolate -> heartbeat true; release -> false;
   restart with a persisted record -> true.

Until then the local pilot console derives the state from the newest
succeeded `ISOLATE_ENDPOINT` / `RELEASE_ISOLATION` command
(`components/fleet/DeviceActions.tsx`), and the CI proves isolation by the
command result and the network.

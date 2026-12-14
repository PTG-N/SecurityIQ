# SecurityIQ endpoint agent — instructions for every session

We are building an in-house endpoint agent that replaces the open-source agents
(Wazuh agent, osquery/Fleet, Velociraptor client, ClamAV, NetBird/OpenZiti
clients, AWX patch playbooks) on Quest Global internal assets. Since decision 13 (14 Dec 2026) the console and the product modules are in
scope where they still depend on the open-source tools; scoring, AI-agent
governance and the ontology keep their logic and only change their data source.

Several Claude sessions work in parallel, one per lane. Lanes stay out of each
other's folders and talk only through the shared contracts.

## Branches

- `feature/endpoint-agent` — integration branch. Contracts live here.
- `lane/<lane-name>` — one per lane, branched from `feature/endpoint-agent`.
  Rebase on it daily; open a PR into it when a slice works end to end.
- Never push to `main`.

## Shared contracts (core lane only)

Read these before writing any lane code. Only the core lane edits them, and a
contract change lands in one commit with its proto change and its tests.

| Contract | Path | What it fixes |
| --- | --- | --- |
| Module interface | `agent/securityiq-agent/internal/module/module.go` | How a capability starts, stops, reports health, takes policy and handles commands |
| Event schema | `agent/securityiq-agent/internal/events/event.go` | The only telemetry type; JSON keys match server `security_event` columns |
| Command catalogue | `agent/securityiq-agent/internal/command/command.go` | Closed set of actions, parameter rules, signature/expiry/replay checks |
| Wire protocol | `proto/securityiq/agent/v1/agent.proto` | Agent ↔ control plane: enrol, session, events, artefacts |
| Test runtime | `agent/securityiq-agent/internal/module/moduletest` | Fake Runtime every lane uses in unit tests |
| Reference | `docs/agent/CONTRACTS.md` | Event types, command list, module names, policy sections |

A lane that needs a contract change writes the proposal in
`docs/agent/proposals/<lane>-<topic>.md` and stops; the core lane applies it.

## Lanes and folder ownership

| Lane | Branch | Owns (may edit) | Module names |
| --- | --- | --- | --- |
| core | `feature/endpoint-agent` | `internal/{module,events,command,agentrt,policy,agent,controlplane,sigkey,identity,transport,spool,supervisor,config}`, `internal/modules/posture/`, `cmd/agent` (incl. `modules.go`, where merged lane modules are registered), `proto/`, `docs/agent/` | `posture`, `agent` |
| windows | `lane/windows` | `internal/modules/telemetry/*_windows.go`, `internal/modules/respond/*_windows.go`, `internal/sensors/etw/` | `telemetry`, `respond` |
| linux | `lane/linux` | `internal/modules/telemetry/*_linux.go`, `internal/modules/respond/*_linux.go`, `internal/sensors/ebpf/` | `telemetry`, `respond` |
| macos | `lane/macos` | `internal/modules/telemetry/*_darwin.go`, `internal/modules/respond/*_darwin.go`, `internal/sensors/esf/` | `telemetry`, `respond` |
| control-plane | `lane/control-plane` | `services/security-api/src/modules/agent-control/`, new migrations, `dispatcher.service.ts` (`edr_delegate` and `agent_operation` branches only), the four agent-operation entries in `modules/response/action-catalogue.ts` (approved 9 Dec 2026), the body limits in `main.ts` and the v1 agent-report flag in `modules/ingest` (decision 12, 11 Dec 2026) | — |
| console | `lane/console` | all of `apps/security-web/` (decision 13, 14 Dec 2026: the whole console runs on the SecurityIQ agent only) | — |
| product | `lane/product` | `services/security-api/src/modules/` other than `agent-control/`, for removing open-source connectors and reading agent data instead (decision 13); additive migrations only; decision gates unchanged | — |
| patch | `lane/patch` | `internal/modules/patch/`, `internal/modules/software/` | `patch`, `software` |
| prevent | `lane/prevent` | `internal/modules/prevent/`, `internal/modules/inventory/`, `agent/securityiq-agent/rules/` | `prevent`, `inventory` |
| collect | `lane/collect` | `internal/modules/collect/`, `agent/securityiq-agent/catalogues/` | `collect` |
| release | `lane/release` | `scripts/`, `.github/workflows/`, installer packaging | — |

Shared, platform-neutral code for a module (types, policy parsing, the
`Module` implementation) goes in the module folder without an OS suffix and is
owned by the **windows** lane for `telemetry` and `respond`. Linux and macOS
lanes add only their `_linux.go` / `_darwin.go` files.

## Non-negotiable rules

1. **No generic execution.** No command, policy field or artefact may run an
   arbitrary command, script or SQL string. `TestNoGenericExecution` enforces it.
2. **Every command is verified** by `command.Verifier` before a module sees it.
   Modules never parse or trust raw server input.
3. **Emit only `events.Event`.** Run `Validate()` in tests with
   `moduletest.Runtime`; an invalid event is dropped in the field.
4. **Fail closed.** Missing keys, tokens or signatures mean "refuse", never
   "use a default". No hard-coded secrets, no `InsecureSkipVerify` outside dev.
5. **User mode first.** No kernel driver, kext or eBPF program that can block
   without the architect's written approval in `docs/agent/decisions/`.
6. **Resource budget:** under 2% average CPU, under 150 MB memory. Hot loops
   check `rt.Budget().Allow()`.
7. **Never mutate device state outside a command handler**, except
   module-private files under `rt.StateDir()`.
8. **Additive changes only** to server migrations, entities and the decision
   gates (see `existing-security-iq-analysis.md` §8 for files never to edit).
9. **Never commit secrets, keys, dumps or installers.** CI runs gitleaks.

## Commands

```bash
cd agent/securityiq-agent
gofmt -l .                       # must print nothing
go vet ./...
go test -race ./...
GOOS=windows go vet ./...        # vet every platform you touched
GOOS=darwin  go vet ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/agent
```

The agent is standard-library only today. Adding a third-party Go module
needs the architect's approval (supply-chain risk on every endpoint).

## Definition of done for a lane slice

- Unit tests with `moduletest.Runtime`, passing with `-race`.
- `go vet` clean for every GOOS the lane touches.
- Tested on a real VM of the target OS; paste the evidence in the PR.
- CPU and memory measured on that VM against the budget.
- `docs/agent/CONTRACTS.md` updated if the lane added a policy section.

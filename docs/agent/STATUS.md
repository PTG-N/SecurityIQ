# Endpoint agent — status

As of 9 Dec 2026, branch `feature/endpoint-agent`. Update this file at every
integration.

## Merged and building

All six targets build (`windows`, `darwin`, `linux` × `amd64`, `arm64`); 19 Go
test packages pass with `-race`. Nothing below has run on a real Windows or
macOS machine yet.

| Area | Lane | State | Verified where |
| --- | --- | --- | --- |
| Contracts: module, events, commands, proto, wire format | core | Done | Unit and drift tests |
| Runtime, governor, replay store, signed policy | core | Done | Unit tests |
| Control-plane client, enrolment (CSR, mTLS), session, uploads, signed artefacts | core | Done | E2E test over real mTLS against a fake control plane |
| Device key sealed with DPAPI on Windows | core | Done | Compiles; Windows test runs in CI only |
| `posture` module (existing sweep + rules, drift events) | core | Done | Unit tests |
| `telemetry` + `respond`, Linux | linux | Done | **Run for real** on Linux 6.18: netlink process events, /proc network, inotify FIM, kill, nftables isolation in a private namespace. 60 s soak: 0.83% of machine CPU, 22 MiB RSS |
| `telemetry` + `respond`, Windows | windows | Verified on a real machine (except isolation) | 9 Dec, Windows Server 2025 build 26100: all 19 packages pass non-elevated. Elevated: ETW process start with parent and SHA-256; file create, modify, rename (old and new path), delete; registry set with full key path; sessions and listening sockets; block-list enforcement in 2.3 s; quarantine DACL; WFP engine read-only. `collect` correct, including BitLocker-absent and patch dates. Isolation (WFP) still needs a disposable VM; CPU and memory over a soak not yet measured on Windows |
| `telemetry` + `respond`, macOS | macos | Not started | Waits on Apple Endpoint Security entitlement |
| `prevent` (hash sets, YARA subset, ransomware) + `inventory` | prevent | Done | Unit tests; 151–545 MB/s scan throughput |
| `patch` + `software` | patch | Done | Fixture tests; apt read-only check on Linux. Windows Update and macOS need VMs |
| `agent-control` server module, migration, dispatcher branch | control-plane | Written | 184 specs run with a stand-in runner; Go↔TS signatures cross-checked. Not yet run with Nest + Postgres |

## Decisions

Decisions 1–4, 8 and 9 were approved on 9 Dec 2026, with safeguards
recorded in `docs/agent/decisions/2026-12-09-decisions-1-4-8-9.md`. A Quest
Global security lead must countersign them before production. The agent
contracts for 1, 3 and 8 are in. Server and module work for all six is in
progress (round 3).

## Known gaps

- Server: Azure Key Vault providers are tested against a fake vault only.
- Windows isolation leaves existing outbound allow rules in effect; full
  isolation needs WFP filters.
- Isolation does not survive a reboot on Linux; re-apply at start-up is proposed.
- `RUN_APPROVED_QUERY` and `COLLECT_ARTEFACT` have no owning module.
- Software packages are capped at 100 MB because artefacts are verified in
  memory; larger packages need streamed download and verification.

## Next lanes

- **release:** service wrappers (Windows service, systemd, launchd), signed
  installers, staged binary apply, API CI.
- **windows (round 2):** run every Windows test on a VM; WFP isolation;
  logon, network listen and file modify events.
- **control-plane (round 2):** run with Nest + Postgres; KMS; renewal.
- **macos:** once the entitlement request is in.

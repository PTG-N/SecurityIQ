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
| Control-plane client, enrolment (CSR, mTLS), session, uploads, signed artefacts, artefact upload (chunked, resumable) | core | Done | E2E test over real mTLS against a fake control plane |
| Device key sealed with DPAPI on Windows | core | Done | Compiles; Windows test runs in CI only |
| `posture` module (existing sweep + rules, drift events; reports over mTLS) | core | Done | Unit tests; devcp E2E over real mTLS |
| `telemetry` + `respond`, Linux | linux | Done | **Run for real** on Linux 6.18: netlink process events, /proc network, inotify FIM, kill, nftables isolation in a private namespace. 60 s soak: 0.83% of machine CPU, 22 MiB RSS |
| `telemetry` + `respond`, Windows | windows | Verified on a real machine (except isolation) | 9 Dec, Windows Server 2025 build 26100: all 19 packages pass non-elevated. Elevated: ETW process start with parent and SHA-256; file create, modify, rename (old and new path), delete; registry set with full key path; sessions and listening sockets; block-list enforcement in 2.3 s; quarantine DACL; WFP engine read-only. `collect` correct, including BitLocker-absent and patch dates. Isolation (WFP) still needs a disposable VM; CPU and memory over a soak not yet measured on Windows |
| `telemetry` + `respond`, macOS | macos | Not started | Waits on Apple Endpoint Security entitlement |
| `prevent` (hash sets, YARA subset, ransomware) + `inventory` | prevent | Done | Unit tests; 151–545 MB/s scan throughput |
| `patch` + `software` | patch | Done | Fixture tests; apt read-only check on Linux. Windows Update and macOS need VMs |
| `agent-control` server module, migration, dispatcher branch | control-plane | Written | 184 specs run with a stand-in runner; Go↔TS signatures cross-checked. Not yet run with Nest + Postgres |

## Decisions

Decisions 1–4, 8 and 9 were approved on 9 Dec 2026, with safeguards
recorded in `docs/agent/decisions/2026-12-09-decisions-1-4-8-9.md`. A Quest
Global security lead must countersign them before production. Agent side of all six is merged (round 3):

- respond: blocks expire on their own, and killing happens only with
  `enforce_blocklist`.
- prevent: canaries live only in agent-owned folders.
- patch and software: long jobs report later through `CompleteCommand`.
- software: packages are fetched on demand from a signed manifest (WIRE.md,
  "Software packages").

Server side merged too:

- fleet enrolment tokens with expiry, a device cap and revocation
- Key Vault ES256 signing
- the accepted status with a 24-hour deadline
- signed software manifests

Software, patch and collection commands can now be approved through the
decision gates as `agent_operation` response actions and reach agents
(`proposals/control-plane-gated-operations.md`, applied).

Moving a tenant to the HSM key re-keys it, so its agents must re-enrol. Still to verify on a real VM:

- Windows: fixed-drive canary folders, msiexec install and uninstall, and
  blocked-process kills.
- Mac: the canary folder.

## Known gaps

- macOS (user mode, merged 9 Dec 2026): blocked programs are killed after
  they start; there are no network, DNS or logon events, and file changes are
  seen by kqueue plus a 60 s rescan. Blocking before execution needs the
  Endpoint Security entitlement. Not yet run on a Mac.

- Server: Azure Key Vault providers are tested against a fake vault only.
- Windows isolation leaves existing outbound allow rules in effect; full
  isolation needs WFP filters.
- Linux isolation is re-applied at start-up after a reboot (fixed, core
  round 4; `TestLinuxIsolationSurvivesReboot`). It is not in force between
  boot and the agent service starting; the release lane's systemd unit
  should start early, not after `network-online.target`.
- `collect` (merged 9 Dec 2026) keeps artefact bundles on the device and
  returns a summary. The upload route now exists on the agent side (core
  round 5: `module.ArtefactUploads`, WIRE.md "Artefact upload", devcp
  routes and `devcp uploads` / `upload get`, E2E-tested with a 10 MB
  resumed upload); the collect module calls it once the collect lane's
  change is merged, and the control-plane endpoint is the control-plane
  lane's. Open points: `proposals/core-upload-retry-and-status.md`.
  `collect` also cannot check the query catalogue's signature itself (`proposals/collect-policy-and-catalogue.md`).
  Its Windows and macOS collectors have not run yet.
- Software packages are streamed to disk and verified against the signed
  manifest's SHA-256 and size; cap configurable, default 2 GB (fixed, core
  round 4). Still open: the server reads packages into memory and caps them
  at 100 MB, and the `software` module refuses files over 100 MB
  (`proposals/core-streamed-packages.md`, control-plane and patch lanes).
- Posture reports travel over the agent's mTLS client to the v1 report
  path (fixed, core round 4); devcp shows them (`devcp posture`). Not yet
  run against the Nest server with a TLS-terminating proxy, which must route
  `/api/v1/agent/report` like `/api/v1/agent-control/*`.

## Next lanes

- **release:** service wrappers (Windows service, systemd, launchd), signed
  installers, staged binary apply, API CI.
- **windows (round 2):** run every Windows test on a VM; WFP isolation;
  logon, network listen and file modify events.
- **control-plane (round 2):** run with Nest + Postgres; KMS; renewal.
- **macos:** run section 4 of `proposals/macos-status.md` on a Mac; ES
  sensor once the entitlement is granted.

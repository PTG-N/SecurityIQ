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

## Decisions needed (architect)

1. **Block-list enforcement outside a command handler** (`respond`): kills
   newly started blocked processes in user mode. Conflicts with CLAUDE.md
   rule 7. Off via `enforce_blocklist: false` until decided.
   `docs/agent/proposals/windows-respond-policy.md`
2. **Ransomware canary files in user folders** (`prevent`): off by default
   (rule 7). Options in `docs/agent/proposals/prevent-policy.md`.
3. **Long-running patch installs** exceed the 5-minute command deadline.
   `docs/agent/proposals/patch-command-deadline.md`
4. **New command types** `INSTALL_SOFTWARE`, `UNINSTALL_SOFTWARE`.
   `docs/agent/proposals/patch-software-commands.md`

Applied: `control-plane-raw-body.md`, `control-plane-posture-transition.md`,
`prevent-inventory-event-type.md` (event schema 2.1.0),
`prevent-on-access-hook.md` (`module.EventObserver`). In progress:
`control-plane-approval-ref.md` (control-plane round 2).

8. **Command-signing key in Azure.** Azure Key Vault cannot hold Ed25519
   keys. Today the Ed25519 command key is stored wrapped by a Key Vault HSM
   key and decrypted into API memory for up to an hour, which is weaker than
   "never leaves the KMS". Proposed: the agent also accepts P-256 (ECDSA)
   signatures, so the key can stay inside the HSM. Standard library only.
   `docs/agent/proposals/control-plane-kms.md`

9. **Fleet enrolment tokens.** Tokens are single-use, so one Intune package
   or Jamf policy enrols one device. Proposed: per-device tokens issued by
   the MDM, or a multi-use token bound to a tenant, an expiry and a device
   count. `docs/agent/proposals/release-fleet-enrolment-tokens.md`

## Known gaps

- Server: Azure Key Vault providers are tested against a fake vault only.
- Windows isolation leaves existing outbound allow rules in effect; full
  isolation needs WFP filters.
- Isolation does not survive a reboot on Linux; re-apply at start-up is proposed.
- `RUN_APPROVED_QUERY` and `COLLECT_ARTEFACT` have no owning module.

## Next lanes

- **release:** service wrappers (Windows service, systemd, launchd), signed
  installers, staged binary apply, API CI.
- **windows (round 2):** run every Windows test on a VM; WFP isolation;
  logon, network listen and file modify events.
- **control-plane (round 2):** run with Nest + Postgres; KMS; renewal.
- **macos:** once the entitlement request is in.

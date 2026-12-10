# Endpoint agent — status

As of 10 Dec 2026, branch `lane/core-r6` (core round 6) on top of
`feature/endpoint-agent` ec36864. Update this file at every integration.

All six targets build (`windows`, `darwin`, `linux` × `amd64`, `arm64`);
27 Go test packages pass with `-race` on Linux.

## Where each module stands

"VM" means a real Windows, Linux or Mac machine, not the development
sandbox. **Only one VM run exists so far:** the Windows Server 2025 run
of 9 Dec 2026 (build 26100, `windows-test-guide.md`). Linux results below
come from the Linux 6.18 development sandbox (root, no systemd); macOS
has not run anywhere.

| Module | Windows | Linux | macOS | Verified on a real machine |
| --- | --- | --- | --- | --- |
| `agent` (core: enrolment, session, commands, policy, artefacts, uploads) | yes | yes | yes | Windows Server 2025 (9 Dec): all test packages pass non-elevated. Linux sandbox: 10-minute soak with devcp (`soak/2026-12-10-linux.md`) |
| `posture` (core) | yes | yes | yes | Unit tests and devcp end-to-end; Linux sandbox. Not checked on a VM |
| `telemetry` | ETW process, file, registry, network; Security log or WTS logons; DNS client | netlink process, sock_diag network, inotify FIM, wtmp/btmp logons, resolved DNS (systemd 252+) | user mode: sysctl polling, kqueue FIM, network and logon polling; no `dns_query`, `image_load` | Windows Server 2025, elevated (9 Dec): process, file, registry, sessions, listening sockets. Round 4 sources (Security log logons, DNS) not yet on a VM. Linux sandbox only; `linux-test-guide.md` lists what still needs a VM |
| `respond` | kill, block-list, quarantine (protected DACL), WFP isolation, netsh fallback | kill, block-list, quarantine, nftables isolation that cuts open TCP flows (SOCK_DESTROY) | kill after start, quarantine, pf isolation | Windows Server 2025: block-list enforcement in 2.3 s, quarantine DACL, WFP read-only. **WFP isolation not run on a VM.** Linux isolation in a sandbox network namespace |
| `prevent` (hashes, YARA subset, archives, cache, canaries) | yes | yes | yes | Unit tests and benchmarks only. Windows canary folder DACL not run |
| `inventory` | yes | yes | yes | Unit tests only |
| `patch` | Windows Update Agent | apt, dnf | softwareupdate | Fixture tests; apt read-only check in the sandbox. Windows Update and softwareupdate not run on a VM |
| `software` | inventory; install and uninstall **MSI only** | inventory; install and uninstall refused | inventory; install and uninstall refused | Fixture tests only |
| `collect` | yes | yes (`services` needs systemd, `logged_in_users` needs utmp) | yes | Windows Server 2025: queries correct, incl. BitLocker-absent and patch dates. Linux sandbox: queries and a triage upload in the soak |

Test guides: `proposals/windows-test-guide.md`, `proposals/linux-test-guide.md`,
`proposals/macos-status.md` section 4, `cmd/devcp/README.md`.

## Security review of 10 Dec 2026 — core lane part

| Finding | State |
| --- | --- |
| SR-05 TLS fails open | Fixed: CA pin mandatory with no waiver, `https://` only, `InsecureSkipVerify` only in `-tags devtls` builds, no redirects (SR-16) |
| SR-04 UNC and device paths | Fixed in the agent: `local_abs_path` kind, `pathsafe.LocalAbs` / `ForOS` / `Local`. The server mirror (`wire/catalogue.ts` still accepts UNC as `abs_path`) is open |
| SR-07 artefact signatures | Fixed in the agent: `securityiq-artifact-v1` signing bytes, rollback protection, streamed artefacts. Byte-identical with the server's signer |
| SR-01 posture endpoint | Agent switched to `POST /api/v1/agent-control/posture` |
| SR-06 state directory | Fixed in the agent: start-up check and repair, macOS default path, pushed rule bundle re-verified. Windows check compiles only; not run on Windows |
| SR-10, SR-12, SR-19, SR-21, SR-23 | Fixed (SR-21: one encoding; low S not enforced yet) |

## Open work

- **Run on VMs.** Everything except the Windows Server 2025 run above.
  First: WFP isolation, the SR-06 Windows ACL check, Windows CPU and memory
  over 30 minutes, and every macOS step.
- **Server (control-plane lane):** mirror `local_abs_path` (refuse UNC,
  device and namespace paths) in `wire/catalogue.ts`; add
  `ARTIFACT_KIND_HASH_SET` (8) to `ARTIFACT_KINDS`; add `collect` to
  `POLICY_SECTIONS`. The agent already refuses what the server would let
  through.
- **Architect:** the `main.ts` part of `control-plane-agent-body-limits.md`
  (outside every lane); a written decision for the isolation re-apply at
  start-up (a rule 7 exception that is implemented but not recorded); the
  decision asked for in `prevent-auto-quarantine.md`; the linux row of the
  CLAUDE.md ownership table (`internal/sensors/linux/`); a Quest Global
  security lead's countersignature on decisions 1–4, 8 and 9.
- **collect lane:** read the query catalogue through
  `module.VerifiedArtefacts` instead of checking that a `.sig` file exists.
- **prevent lane:** replace the local `pathsafe.go` stand-in with
  `internal/command/pathsafe`; read pushed YARA and hash sets through
  `module.VerifiedArtefacts`.
- **windows lane:** make `etw.CheckLocalAbs` call `pathsafe.LocalAbs`;
  add `file_modify` to the default telemetry event types; let
  `Responder.Isolate` report closed flows; chown quarantined samples to
  SYSTEM or root (`release-state-dir-trust.md` ask 3, with the linux and
  macos lanes).
- **release lane:** remove the system-roots and plain-http waivers from the
  installers (`core-ca-pin.md`); update the macOS path in
  `docs/AGENT-DEPLOYMENT.md`.
- **macOS:** blocked programs are killed after they start; no `dns_query`
  or `image_load`. Blocking before execution needs the Endpoint Security
  entitlement.

## Decisions

Decisions 1–4, 8 and 9 were approved on 9 Dec 2026
(`decisions/2026-12-09-decisions-1-4-8-9.md`). They must be countersigned
by a Quest Global security lead before production. Moving a tenant to the
HSM key re-keys it, so its agents must re-enrol.

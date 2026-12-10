# Endpoint agent — status

As of 10 Dec 2026, branch `lane/core-r7` (core round 7) on top of
`feature/endpoint-agent` 7eec11b (control-plane round 9, patch round 2).
Update this file at every integration.

All six targets build (`windows`, `darwin`, `linux` × `amd64`, `arm64`);
29 Go test packages pass with `-race` on Linux (core round 7).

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

Test checklist: **`TESTING.md`** (one ordered list per OS, for the
programme owner). The older guides stay as detailed references:
`proposals/windows-test-guide.md`, `proposals/linux-test-guide.md`,
`proposals/macos-status.md` section 4, `cmd/devcp/README.md`.

## Security review of 10 Dec 2026: every finding

"Fixed" means the code and tests are merged on `feature/endpoint-agent`
(or on `lane/core-r7` for this round's core items). No fix has run on a VM
yet unless the row says so.

| Finding | Owner | State |
| --- | --- | --- |
| SR-01 posture endpoint unauthenticated | control-plane, core | Fixed: authenticated `POST agent-control/posture` (control-plane round 7); agent uses it (core round 6) |
| SR-02 approvals reusable, not bound to parameters | control-plane | Fixed: bound to parameters, recent, single use (control-plane round 8) |
| SR-03 quarantine/restore follow swapped parents | windows, linux, macos | Fixed in respond (windows round 4, linux round 2); Windows junction tests are in `TESTING.md` W2 |
| SR-04 UNC and device paths | core, control-plane, prevent, windows | Fixed: `pathsafe` (core rounds 6–7, now every slash spelling of `\??\` and `\GLOBAL??\`), server `wire/pathsafe.ts`, prevent and telemetry policy paths. **Open:** the server port must copy round 7's `\??`/`\GLOBAL??` rule (its interop will flag the new Go vectors); `QUARANTINE_FILE.path` in `modules/response/action-catalogue.ts` (`control-plane-response-path-pattern.md`, owner of `modules/response` needed) |
| SR-05 TLS fails open | core, release | Fixed: CA pin mandatory, `https` only, no skip-verify in release builds, no redirects; installers require a CA |
| SR-06 state directory takeover | core, release | Fixed: agent start-up check and repair, installers reset the tree, macOS path. Windows check not run on a VM |
| SR-07 raw artefact signatures | core, control-plane | Fixed: `securityiq-artifact-v1`, rollback protection, per-tenant monotonic releases |
| SR-08 software trust from uploader | control-plane, patch | Fixed: tenant-private packages (server); MSI signer and ProductCode verified before install (patch round 2) |
| SR-09 no device revoke | control-plane | Fixed: device revoke; revoked devices cannot re-enrol |
| SR-10 redaction gaps; token on a command line | core, release | Fixed (core round 6; round 7 made it ~150× faster with identical output); installer passes the token by file |
| SR-11 YARA padding evasion | prevent | Fixed (prevent round 4) |
| SR-12 posture probes through PATH | core | Fixed: absolute allow-listed probes |
| SR-13 predictable temp file | release | Fixed (release round 3) |
| SR-14 adopted canary folder | prevent | Fixed (prevent round 4) |
| SR-15 rate limit before auth | control-plane | Fixed: JSON parsed after auth (round 7). The `main.ts` body limit is outside every lane (architect) |
| SR-16 redirects followed | core | Fixed |
| SR-17 tenant-wide approval check | control-plane | Fixed (with SR-02) |
| SR-18 protected-path prefix test | windows | Fixed (windows round 4) |
| SR-19 budget overshoots | core | Fixed: streamed binaries, one pending update per kind |
| SR-20 hostname not validated | control-plane | Fixed (round 7) |
| SR-21 ES256 malleability | core | Fixed: one encoding (r‖s); the agent stores the canonical low-S form. High S is still accepted on purpose (Key Vault output is not normalised; nothing is keyed on signature bytes); reasons in WIRE.md "Signing keys" |
| SR-22 no command-key rotation; DPAPI reported as keystore | core, control-plane | Fixed: signed `key_rotation`, 24 h grace, durable key ring, `command_key_sha256` on every poll, devcp `rotate-key`, end-to-end tests; server side merged (control-plane round 9), golden vectors cross-checked byte for byte. New `KEY_BACKEND_DPAPI_MACHINE` (5). **Open:** server must map value 5 (it scores unknown values as software today, which is honest); server should re-send artefact notices after a device switches keys |
| SR-23 exec test by name only | core | Fixed: every process-starting call site is listed and counted |
| SR-24 self-reported result stored as authoritative | control-plane | **Open.** WIRE.md now states results are self-reported evidence; `agent-command.service.ts` still writes `authority: 'authoritative'` |

### CLAUDE.md rules (review table, updated)

| # | Rule | Holds now? |
| --- | --- | --- |
| 1 | No generic execution | Yes in code: exec call sites counted (SR-23); MSI installs need a bound, single-use approval (SR-02) and a verified signer (SR-08) |
| 2 | Every command verified | Yes; the verifier now takes the command-key ring |
| 3 | Emit only `events.Event` | Yes; full posture reports go over the authenticated posture route (SR-01) |
| 4 | Fail closed | Yes for the agent (SR-05, SR-06; a bad key-rotation record stops the agent instead of falling back). Not on a VM yet |
| 5 | User mode first | Yes |
| 6 | Resource budget | Fixed in code (SR-19); **not measured on any VM** (`TESTING.md` W14, L10, M12) |
| 7 | No device change outside a command handler | Partly: the isolation re-apply at start-up has no written decision |
| 8 | Additive changes only | Yes (proto: new messages, fields and enum value only) |
| 9 | No secrets committed | Yes |

## Open work

- **Run on VMs** with `TESTING.md`. First: Windows W14–W16 (CPU and
  memory, WFP isolation), the SR-06 Windows ACL check (W5 starts the agent
  on a fresh state folder), every Mac step, and the key rotation on each OS.
- **control-plane lane:** copy round 7's `\??` / `\GLOBAL??` rule into
  `wire/pathsafe.ts`; map `KEY_BACKEND_DPAPI_MACHINE`; point
  `interop-key-rotation.ts` at `agent.KeyRotationSigningBytes`; re-send
  `UpdateNotice`s for installed artefacts once a device reports the new
  key; SR-24 (store results as self-reported).
- **collect lane:** the high-entropy token scanner stays lane-local; moving
  it into `events` changes every event's output and needs agreement
  (`collect-shared-redaction.md`, item 2).
- **prevent lane:** the pattern validator and fixed-drive check stay
  lane-local (`prevent-pushed-sets-docs.md`).
- **windows lane:** make `etw.CheckLocalAbs` call `pathsafe.LocalAbs`;
  add `file_modify` to the default telemetry event types; let
  `Responder.Isolate` report closed flows; chown quarantined samples to
  SYSTEM or root (`release-state-dir-trust.md` ask 3, with the linux and
  macos lanes).
- **release lane:** update the macOS path in `docs/AGENT-DEPLOYMENT.md`.
- **macOS:** blocked programs are killed after they start; no `dns_query`
  or `image_load`. Blocking before execution needs the Endpoint Security
  entitlement.

## Decisions still needed

1. **Isolation re-apply at start-up** (architect): a rule 7 exception that
   is implemented on all three OSes but not written down in
   `docs/agent/decisions/`.
2. **Automatic quarantine** (architect): `prevent-auto-quarantine.md`.
3. **`main.ts` body limits** (architect): `control-plane-agent-body-limits.md`
   touches a file outside every lane.
4. **`modules/response` owner** for the `QUARANTINE_FILE.path` pattern
   (`control-plane-response-path-pattern.md`, SR-04 defence in depth).
5. **CLAUDE.md ownership table** (architect): the linux row should read
   `internal/sensors/linux/`.
6. **Countersignature** by a Quest Global security lead on decisions 1–4,
   8 and 9 before production.
7. **Key-rotation operations** (programme owner and security lead): how
   often to rotate the command key, who may start a rotation (the server
   needs `config:write` and `endpoint:agent_manage`), and how to handle
   devices offline for the whole 24-hour grace period (they must re-enrol).
8. **Low S** (security lead): accept the round 7 position (accept either S,
   store low S), or ask the control plane to normalise Key Vault output so
   a later agent can require low S.

## Decisions taken

Decisions 1–4, 8 and 9 were approved on 9 Dec 2026
(`decisions/2026-12-09-decisions-1-4-8-9.md`). They must be countersigned
by a Quest Global security lead before production. Moving a tenant to the
HSM key re-keys it, so its agents must re-enrol.

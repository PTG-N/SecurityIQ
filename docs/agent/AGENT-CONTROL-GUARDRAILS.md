# Agent control and guardrails (lane `agentctl`)

**Status:** design, 18 Dec 2026. Written before the code; the code wins where
they disagree, and this file is then the bug.
**Owner:** lane `agentctl` (branch `lane/agentctl`).
**Scope:** the owner's request for "full agent control features and
guardrails": agent self-protection, fleet control from the console, and
safety guardrails enforced in code on the server and on the agent.

Nothing here adds a kernel driver, a kext or a blocking eBPF program
(CLAUDE.md rule 5). The case for a signed Windows driver is a proposal for
the architect: `proposals/agentctl-signed-driver.md`.

The honest limit of everything in part A: **a local administrator (root,
SYSTEM) can always stop a user-mode agent.** User-mode self-protection makes
that slow, noisy and reported. It does not make it impossible. The console
says so on the Sensor integrity and Guardrails pages.

---

## 0. Folders and ownership

| Path | What |
| --- | --- |
| `agent/securityiq-agent/internal/guard/` | Agent-side guard: the `agentctl` policy section, safe mode, kill switches, module on/off, protected assets, circuit breakers, the command gate, the policy overlay, tamper checks, uninstall tokens and offline codes |
| `agent/securityiq-agent/internal/selfprotect/` | OS hardening: Windows service DACL, recovery actions, service SID, folder ACLs; Linux unit immutability and drop-in checks; macOS file modes |
| `agent/securityiq-agent/cmd/agent/` (new files `watchdog*.go`, `harden*.go`, `uninstall_token.go`) | `watchdog`, `harden`, `authorize-uninstall` commands |
| `services/security-api/src/modules/agent-guard/` | Server: guardrail settings, protected assets, command guard, decisions log, rate limits, blast radius, two-person requests, uninstall tokens, safe mode, kill switches, module control, update rings, pins, rollback, tamper and silence alerts |
| `apps/security-web/src/app/agent-fleet/guardrails/`, `.../fleet-control/` | Console: Guardrails page, Fleet control page |
| `deploy/local-pilot/ci/agentctl-e2e.mjs`, `scope-agentctl.mjs` | Pilot end-to-end proof and route check |

Small edits outside these folders (kept separate, listed in the report):
`internal/module` (one optional interface, three registry hooks),
`internal/command` (four commands, one optional parameter), `internal/agent`
(wiring), `proto`, `docs/agent/CONTRACTS.md`, the `devicecontrol`, `dlp` and
`firewall` modules (one file each implementing the suspend hook plus a
one-line check), `agent-command.service.ts` and `agent-session.service.ts`
(one optional hook each), `wire/catalogue.ts`, packaging hooks and units,
`detect/protection.service.ts` (sensor-integrity view), `app.module.ts`,
`Shell.tsx`, `e2e.mjs`, `local-pilot.yml`, `agent.yml`.

---

## A. Agent self-protection (user mode only)

### A.1 Windows

| Control | How | Where |
| --- | --- | --- |
| Service DACL | `SetServiceObjectSecurity` with SDDL `D:P(A;;FA;;;SY)(A;;LCRPRC;;;BA)(A;;LCRPRC;;;IU)(A;;LCRPRC;;;SU)`: SYSTEM has full control; Administrators and users may query, read and interrogate; **only SYSTEM can stop, pause, change configuration or delete** the service. Applied to `SecurityIQAgent` and `SecurityIQWatchdog`. An administrator can still take ownership (`WRITE_OWNER` is implied for owners) or edit the registry; that is the user-mode limit, and the agent reports it (A.4) | `selfprotect.HardenService` (`securityiq-agent harden`, run by the installer and upgrades; idempotent). The running agent never changes these itself (rule 7): it checks them every 60 s and reports drift (A.4) |
| Recovery actions | `ChangeServiceConfig2W(SERVICE_CONFIG_FAILURE_ACTIONS)`: restart after 5 s, 10 s, 30 s, reset after 1 day; `SERVICE_CONFIG_FAILURE_ACTIONS_FLAG` = true, so a non-zero exit (including the agent's own "restart required" exit 75) also restarts | same |
| Service SID | `SERVICE_CONFIG_SERVICE_SID_INFO` = `SERVICE_SID_TYPE_UNRESTRICTED`, so the folder ACLs below can name `NT SERVICE\SecurityIQAgent` | same |
| Folder and file ACLs | Protected DACLs (no inheritance from the parent): install folder `C:\Program Files\SecurityIQ` = SYSTEM full, Administrators read and execute, Users read and execute; state folder `C:\ProgramData\SecurityIQ` = SYSTEM full, Administrators read (the existing `config.SecureStateDir` owner check stays); `config.json` = SYSTEM full, Administrators read. Applied with `SetNamedSecurityInfoW` | same |
| Watchdog | A second service `SecurityIQWatchdog`, same binary, `securityiq-agent.exe watchdog`. Every 10 s it queries `SecurityIQAgent`; stopped without a valid planned-stop record (A.3) → `StartService` and a tamper record. The agent checks `SecurityIQWatchdog` every 30 s the same way. Each restarts the other; stopping both at once is possible for SYSTEM and is reported by the server as an unexpected silence (A.4) | `cmd/agent/watchdog*.go`, `internal/guard/watchdog.go` |

The watchdog has no network access of its own, no command handling and no
modules. It writes tamper records to `<state>\guard\tamper\*.json`; the agent
emits them as `agent_tamper` events at its next start or within 30 s.

### A.2 Linux

| Control | How |
| --- | --- |
| systemd hardening | Already strict (capabilities, syscall filter, `ProtectSystem`). Added: `OOMScoreAdjust=-900` (the OOM killer picks the agent last), `KillMode=mixed` stays, `Restart=always` stays, `RestartSec=5` |
| Watchdog unit | `securityiq-agent-watchdog.service` runs `securityiq-agent watchdog`: every 10 s `systemctl is-active securityiq-agent.service`; inactive without a valid planned-stop record → `systemctl start` and a tamper record. The agent checks the watchdog unit every 30 s. `Restart=always` on both. Fixed program paths and arguments, no shell (rule 1) |
| Immutable unit | `securityiq-agent harden` (run by the package's `configure` hook) sets the immutable attribute (`FS_IMMUTABLE_FL`, `ioctl FS_IOC_SETFLAGS`) on `/usr/lib/systemd/system/securityiq-agent.service` and `...-watchdog.service`. The package hooks clear it (`securityiq-agent harden --undo`, fixed paths) before an upgrade or removal. The running agent only checks the flag (rule 7). Not on the binary: self-update and package upgrades replace it; its hash is checked instead (A.5) |
| Drop-in protection | systemd lets root override a unit through drop-ins. The agent lists `securityiq-agent.service.d/` and `securityiq-agent-watchdog.service.d/` under `/etc/systemd/system`, `/run/systemd/system` and `/usr/lib/systemd/system` every 60 s; any file other than the packaged `patch-override.conf` is a `unit_override` tamper event (path and SHA-256) |
| State modes | `/var/lib/securityiq` 0700 root, files 0600 (already `config.SecureStateDir`); `/etc/securityiq` 0755 root, `agent.env` and `ca.pem` 0644 root. The agent re-checks modes every 60 s and reports a change as `state_changed` |

### A.3 Uninstall and stop protection

**Token.** Uninstalling or stopping the agent needs a per-device,
time-limited, signed **uninstall token** from the console:

1. Person A requests it in the console (device, purpose `uninstall` or
   `stop`, reason, validity 1–24 h, default 4 h). Capability
   `endpoint:agent_manage`.
2. Person B (not A) approves it. Capability `response:approve`. The server
   signs it and shows it once to the approver and the requester.
3. The token is `siq-ut1.<payload>.<signature>` (base64url, no padding).
   The payload is the length-prefixed encoding (as commands, WIRE.md) of:
   domain `securityiq-uninstall-token-v1`, token id (UUID), device id,
   tenant id, purpose, `not_before`, `not_after` (Unix seconds). The
   signature is the tenant **command key** over those bytes (the key each
   device already pins; Ed25519 or ES256 r‖s, decision 8).
4. On the device the packaging scripts run
   `securityiq-agent authorize-uninstall --token-file <f>` (or
   `--token-env SECURITYIQ_UNINSTALL_TOKEN`). It checks the signature with
   the device's command-key ring, the device id, the purpose, the window
   (local clock, ±5 min skew), and that the id was not used before
   (`<state>/guard/uninstall-used.json`). On success it writes the
   planned-stop record `<state>/guard/planned-stop.json` {purpose, token id,
   until = not_after} and exits 0; otherwise it prints why and exits 4.
5. The agent and the watchdog read the planned-stop record: they do not
   restart each other, and the agent's shutdown is reported as
   `agent_health` `kind: planned_stop` with the token id, not as tamper.

**Offline break-glass code.** For a device that cannot reach the console
(and so cannot be told anything new), a per-device offline code:

- The server derives `code = base32(HMAC-SHA256(K_tenant, "siq-offline-v1" ‖
  device_id ‖ generation))[:20]` (grouped as `XXXXX-XXXXX-XXXXX-XXXXX`), with
  `K_tenant` a random 32-byte secret per tenant held encrypted in the
  database (the existing `AGENT_*` key material handling). The code is never
  stored.
- The agent holds only a verifier: `SET_UNINSTALL_CODE {codeVerifier,
  generation}` (signed command, no approval) carries
  `hex(PBKDF2-HMAC-SHA256(code, salt = "siq-offline-v1|" + device_id + "|" +
  generation, 100000 iterations, 32 bytes))`. The server issues it
  automatically to each device that has none for the current generation.
- Revealing a code in the console needs the same two-person request as a
  token (purpose `offline_code`). Helpdesk reads it to the person at the
  device, who runs `securityiq-agent authorize-uninstall --offline-code
  XXXXX-...`. One use: the agent records the generation as spent; the server
  bumps the generation when the code was revealed and re-issues
  `SET_UNINSTALL_CODE` at the device's next check-in.
- Five wrong codes lock the offline path for one hour (`uninstall-used.json`),
  each attempt is an `agent_tamper` `kind: uninstall_refused`.

**Packaging honours it.** `deb/prerm remove`, the rpm `%preun` (erase),
`install.sh --uninstall`, `install-agent.ps1 -Uninstall`, the Intune
`uninstall.ps1` and the MSI (`UNINSTALL_TOKEN_FILE`, custom action before
`StopServices`) call `authorize-uninstall`; a non-zero exit aborts the
removal with the reason. Upgrades need no token. When uninstall protection
is off by policy (`agentctl.uninstall_protection.enabled: false`) or the
device never enrolled, `authorize-uninstall` succeeds without a token and
says so. Default for an enrolled device: **on**.

**Unchanged:** the isolation break-glass of DEPLOY-INTERNAL.md 14a. It needs
no token (it releases network isolation, it does not stop the agent).

**Limits.** Root/SYSTEM can delete files, kill both services, clear the
immutable flag or edit the registry without any token. The token gates the
supported paths (packages, MSI, scripts) and makes everything else visible:
the agent reports `agent_killed`, `service_stopped` or goes silent, and the
server raises the alert of A.4.

### A.4 Tamper detection and reporting

All as `agent_tamper` events (existing type, essential, never shed), severity
`high` unless stated, `raw_event.kind` one of:

| kind | Detected by | When |
| --- | --- | --- |
| `service_stopped` | watchdog (record) / agent (SIGTERM without planned stop) | the agent or watchdog service was stopped without a valid planned-stop record |
| `watchdog_stopped` | agent | the watchdog service is not running (restarted) |
| `service_config_changed` | agent | Windows: service config or DACL differs from what `harden` set; Linux: unit file hash changed |
| `unit_override` | agent (Linux) | a drop-in that SecurityIQ did not ship |
| `binary_changed` | agent | own executable's SHA-256 differs from the recorded one and no update was applied (A.5) |
| `config_changed` | agent | `config.json`, `ca.pem` or `agent.env` changed while the agent ran (`medium`) |
| `state_changed` | agent | state folder owner or mode changed, credentials file changed outside an enrolment or renewal |
| `policy_rollback` | agent | the stored policy version is lower than the highest the agent ever applied |
| `clock_backwards` | agent | wall clock moved back more than 2 min against the monotonic clock, or start-up time is before the last recorded run (`medium`) |
| `debugger_attached` | agent | Linux `TracerPid` ≠ 0; Windows `IsDebuggerPresent` / `CheckRemoteDebuggerPresent`. Checked every 30 s. macOS: not checked |
| `agent_killed` | agent at next start | the previous run did not end cleanly (killed, crashed, power loss): `running` marker still present |
| `uninstall_refused` | `authorize-uninstall` | a token or offline code failed (`medium`; five in a row: `high`) |

Planned events: `agent_health` with `kind: planned_stop` (token id,
purpose) and `kind: restart_required` (module enabled by policy).

**Server.** The tamper service (agent-guard) runs every 60 s per tenant:

- every new `agent_tamper` event → an alert (`raiseFromSource`, source
  `AGENT`, `sourceRuleId` `agentctl.tamper.<kind>`, deduplicated per event);
- an agent silent for longer than `silence_alert_minutes` (default 15) whose
  last `agent_health` is not a `planned_stop` inside its token window → alert
  `agentctl.silent_unexpected` (high). A planned stop is recorded but raises
  no alert;
- the existing **sensor-integrity** view (`detect/protection.service.ts`)
  gains: `planned_stop` (info) instead of `silent` when the silence is
  planned, `tamper:<kind>` findings with the kinds of the last 7 days, and
  `audit_only` when a module is in safe mode, kill-switched or tripped.

### A.5 Integrity

- At start the agent hashes its own executable. If
  `<state>/artifacts/ARTIFACT_KIND_AGENT_BINARY/<its version>` and the `.sig`
  exist (it came by self-update), the hash must equal that signed file's; a
  mismatch is `binary_changed`. Otherwise the hash is compared with the one
  recorded at the last start (first start records it). A change with a new
  `collect.AgentVersion` and a matching update record is expected and
  re-baselined; anything else is `binary_changed`.
- Updates: unchanged and already strict. An agent binary is staged only
  with a command-key signature over its SHA-256 (SR-07); `apply-update`
  verifies it again, refuses downgrades, and on Windows also requires a
  valid Authenticode signature from the same publisher. Unsigned updates are
  refused.

### A.6 macOS

On hold (DEPLOY-INTERNAL.md). The launchd plist has `KeepAlive` true; the
agent checks `/Library/LaunchDaemons/com.securityiq.agent.plist` is root:wheel
0644 and its state folder 0700, and reports changes as above. No watchdog.

---

## B. Fleet control from the console

### B.1 Agent updates: signed releases, rings, pins, rollback, halt

What exists: signed agent-binary releases (`agent_artifact_release`, SR-07),
monotonic versions, per-device staging and verification, `apply-update`
with a local 5-minute health check and local rollback.

Added (server, `agent-guard/rollout`):

- **Rollout** of one agent-binary version: rings `pilot`, `early`,
  `broad`, each a **cumulative percentage** of the eligible fleet (defaults
  5 %, 25 %, 100 %), a minimum soak per ring (default 60 min), health
  thresholds, and a state: `running`, `paused`, `halted`, `rolled_back`,
  `completed`.
- **Ring membership** is stable: a device is in the rollout's current
  ring when `bucket(device_id) < cumulative %`, `bucket` = first 4 bytes of
  SHA-256(rollout id ‖ device id) mod 10 000. Devices of a group can be
  forced into `pilot` (list of groups).
- **Offering:** the session service asks the rollout service which
  agent-binary versions a device may be offered. A version under a rollout
  is offered only to devices in an open ring and only while `running`; a
  group **pin** (group → version) wins over everything: the group is offered
  that version and nothing newer. Versions without a rollout behave as today.
- **Health per ring** (evaluated every 60 s from heartbeats and events of
  devices that report the rollout's version): crash rate (`agent_killed`
  tamper events and failed modules per device-hour; default > 0.5), CPU over
  budget (share of devices with `cpu_percent` > 2; default > 20 %),
  heartbeats lost (share of devices in the ring silent > 15 min; default >
  20 %). Each threshold is set per rollout within hard limits.
- **Automatic rollback:** a breach sets the rollout `rolled_back`: no device
  is offered the version again, and every device that reports it staged or
  installed gets `ROLLBACK_AGENT_UPDATE {version, sha256}`. The agent
  removes the staged binary and records the SHA-256 as rejected, so
  `apply-update` never installs it; if it is already installed, it writes
  `<state>/update/rollback-request.json` and the updater restores
  `securityiq-agent.previous` when that file's SHA-256 is the one the
  agent recorded before the update. A rollback is one step back to the
  binary this device itself ran before; it never installs an older
  *release* from the server (SR-07 anti-rollback stays).
- **Pause / halt:** `paused` stops new rings from opening (devices already
  offered keep it); `halted` stops offering at once. Both reversible
  (resume), audited.

### B.2 Module control

`agentctl.modules` (per group, signed policy): module name → `true` | `false`.
A module set `false` is stopped (`Registry.Disable`) and reports health
`disabled`. Turning a module back on needs a restart of the agent (modules
are started once per process): the agent writes a planned-stop record with
purpose `restart`, reports `restart_required`, acks the policy and exits
with code 75 after the next session; systemd, the Windows recovery actions
or the watchdog start it again. `agent`, `agentctl` and `posture` cannot be
turned off; `respond` cannot be turned off while the device is isolated.
Each module's state per device is the heartbeat's module health (existing)
plus the guard state (B.3) on the Fleet control page.

### B.3 Safe mode (maintenance mode)

One signed command (`SET_SAFE_MODE {state: on|off, reason}`, per device) or
policy (`agentctl.safe_mode: true`, per group) puts a device in safe mode:
**monitoring only**. Every enforcing feature is off except isolation:

| Feature (closed set) | Off means |
| --- | --- |
| `process_block` | `TERMINATE_PROCESS`, `BLOCK_PROCESS`, `BLOCK_HASH` refused; respond's blocklist is not enforced (policy overlay `respond.enforce_blocklist: false`) |
| `quarantine` | `QUARANTINE_FILE` refused; prevent's automatic quarantine off (overlay `prevent.auto_quarantine.enabled: false`) and `LocalQuarantine` refused |
| `firewall` | `APPLY_FIREWALL_POLICY` refused; the firewall module removes the managed rules from the OS and keeps its record (suspended); resumes re-apply the record |
| `device_control` | `APPLY_DEVICE_CONTROL` refused; devicecontrol behaves as `mode: audit` (blocks lifted, would-be blocks reported `detected`) |
| `dlp_block` | `APPLY_DLP_POLICY` refused; dlp is disarmed (audit only) |
| `config_enforce` | `APPLY_CONFIG_BASELINE` refused; config drift re-apply off (overlay `config.enabled: false`) |
| `web_filter` | `APPLY_DNS_FILTER` refused (the resolver keeps answering; nothing is undone) |
| `software_changes` | `INSTALL_SOFTWARE`, `UNINSTALL_SOFTWARE`, `INSTALL_PATCHES` refused |
| `isolation` | `ISOLATE_ENDPOINT` refused. **Not part of safe mode**; only a kill switch turns it off. An isolation in force is never released by any guardrail |

**Rule 7.** Safe mode or a kill switch arriving by *policy* makes the
`firewall`, `devicecontrol` and `dlp` modules lift enforcement without a
command. Only ever less enforcement, never more; resuming re-applies only
what an earlier verified command applied. This is listed for the
architect's decision in the lane report; the command path (`SET_SAFE_MODE`)
needs no exception.

Reversals (`UNBLOCK_*`, `RESTORE_FILE`, `RELEASE_ISOLATION`, `REMOVE_*`,
`REVERT_CONFIG`) are never refused: they only reduce enforcement. Safe mode
is reversible (command `off`, or policy `false`; the device is in safe mode
while **either** says on) and every change is an `agent_health` event and a
server audit entry.

### B.4 Global kill switch per enforcing feature

`agentctl.kill_switches: ["firewall", ...]`. Engaging or releasing a switch
is a two-person request (`endpoint:agent_manage` asks, `response:approve`
approves, not the same person). On approval the server republishes the
`agentctl` section into the tenant default policy **and every group policy**
in one transaction; devices receive it at their next session poll (the
long poll returns at once when a newer policy exists), so the switch is in
force **within one check-in interval**. The server also refuses commands of a
killed feature at once (C.1).

---

## C. Safety guardrails

Enforced in code on both sides; settings are configurable per tenant
**within hard limits** compiled into the server (`agent-guard/limits.ts`)
and the agent (`guard/limits.go`). Out-of-range settings are refused, never
clamped silently.

### C.1 Server command guard

`AgentCommandService.issue` calls the guard (`AGENT_COMMAND_GUARD`, optional
injection) after parameter and approval checks and before signing. In order:

1. **Kill switch / safe mode:** the type's feature is killed for the tenant,
   or the device's group is in safe mode → refused (`kill_switch:<feature>`,
   `safe_mode`).
2. **Protected assets:** for `ISOLATE_ENDPOINT`, `QUARANTINE_FILE`,
   `BLOCK_HASH`, `BLOCK_PROCESS`, `TERMINATE_PROCESS`, `APPLY_FIREWALL_POLICY`
   on a protected device → refused unless an approved two-person override
   for that device and type is unused and unexpired; then the command gets
   `guardOverride=<override id>` (signed) and the override is spent.
   `TERMINATE_PROCESS` / `BLOCK_PROCESS` naming a protected process, and
   `QUARANTINE_FILE` under a protected path, are refused on every device.
3. **Rate limits** on destructive types (those in C.3), counting commands
   issued in the last hour: per tenant (default 300, hard cap 2 000), per
   operator (default 100, cap 500), per device (default 60, cap 100).
4. **Blast radius:** device-changing types (C.3) counted as distinct devices
   per type per tenant in the window (default 60 min). Above `N` devices
   (default 10, hard cap 500) or `X %` of the active fleet (default 10 %, hard
   cap 50 %) the command needs a **blast-radius approval** (two-person
   request naming type, maximum devices, wave size, wave interval). With one,
   commands go out in **waves**: at most `wave_size` new devices per
   `wave_interval`; a command beyond the current wave is refused with the
   time the next wave opens. **Hard caps** (devices per window: 2 000; % of
   fleet: 50 %) refuse even with an approval.

Every decision (allowed with a guardrail involved, refused, needs approval)
is a row in `agent_guard_decision` and an audit entry; the Guardrails page
lists them.

Rollouts (update rings, safe mode for a group, kill switches) go through the
same blast-radius accounting.

### C.2 Protected assets

`agent_protected_asset`: device ids, endpoint tags (default protected tags
`domain-controller`, `securityiq-server`, `critical-infrastructure`),
process names and path prefixes. Adding is `endpoint:agent_manage`;
removing needs a second person. The `agentctl.protected` section carries the
device ids of the tenant's protected devices (≤ 5 000), the process names
(≤ 256) and path prefixes (≤ 256) to every device. **The agent refuses the
same commands itself** when its own device id is listed (or it detects it is
a Windows domain controller) unless the command carries `guardOverride`; and
refuses protected processes and paths always. Overrides need two people.

### C.3 Destructive and device-changing types

Destructive (rate limited): `TERMINATE_PROCESS`, `BLOCK_PROCESS`,
`BLOCK_HASH`, `QUARANTINE_FILE`, `ISOLATE_ENDPOINT`, `UNINSTALL_SOFTWARE`,
`APPLY_FIREWALL_POLICY`, `APPLY_DEVICE_CONTROL`, `APPLY_DLP_POLICY`,
`APPLY_CONFIG_BASELINE`, `ROLLBACK_AGENT_UPDATE`.
Device-changing (blast radius): the destructive list plus `INSTALL_SOFTWARE`,
`INSTALL_PATCHES`, `APPLY_DNS_FILTER`, `SET_SAFE_MODE`.

### C.4 Agent-side circuit breakers

Per enforcing module (`respond`, `prevent`, `devicecontrol`, `firewall`,
`dlp`, `config`), configured by `agentctl.circuit_breaker`:

| Trigger | Default | Limits |
| --- | --- | --- |
| Enforcement actions per minute (events the module emits with `response_status` `blocked` or `quarantined`, automatic `response_action`, drift `config_change` `applied`) | 60 | 5–1 000 |
| Crashes (panics the registry caught, failed starts) in `crash_window`, persisted across restarts | 3 in 1 h | 1–20, 10 min–24 h |
| Sustained over budget (CPU > 2× budget or memory > 150 MB for `budget_window`) | 5 min | 1–60 min |

Go cannot measure CPU per goroutine, so a sustained budget breach trips the
enforcing module that emitted the most events during the breach (reason
`budget`, the numbers in the event); with no enforcing activity nothing
trips and the breach is only reported. Agent crash loops (three unclean
exits in 10 min, A.4 `agent_killed`) trip every enforcing module.

A tripped module drops to **audit-only** (the same mechanics as safe mode,
for that module's features only), reports `agent_health` `kind:
circuit_breaker` with the trigger and numbers, and stays tripped across
restarts until `RESET_CIRCUIT_BREAKER {module}` (a module name or `all`).

### C.5 Every guardrail decision is audited

Agent: `agent_health` `kind: guardrail_refusal` for every refused command
(command id, type, rule), `kind: guard_state` on every change and hourly
(safe mode and its sources, kill switches, tripped modules, suspended
modules, disabled modules, protected flag). Server: `agent_guard_decision`
rows plus the hash-chained audit log. The console Guardrails page shows
settings and limits, decisions, protected assets, open two-person requests,
kill switches and tripped breakers fleet-wide.

---

## D. Contracts added

| Contract | Values |
| --- | --- |
| Commands (proto `CommandType`) | `SET_SAFE_MODE` {state catalog_id `on`\|`off`, reason display_text}; `RESET_CIRCUIT_BREAKER` {module catalog_id}; `ROLLBACK_AGENT_UPDATE` {version catalog_id, sha256 sha256}; `SET_UNINSTALL_CODE` {codeVerifier sha256, generation catalog_id}. None needs `approval_ref` at the agent; the server requires a second person for `SET_SAFE_MODE` on more than one device (blast radius) and issues the other three itself. Owning module: `agentctl` (new core-registered module) |
| Optional parameter | `guardOverride` (catalog_id) on `ISOLATE_ENDPOINT`, `QUARANTINE_FILE`, `BLOCK_HASH`, `BLOCK_PROCESS`, `TERMINATE_PROCESS`, `APPLY_FIREWALL_POLICY` |
| Policy section | `agentctl` (unknown keys refused): `safe_mode`, `kill_switches`, `modules`, `protected.{devices,processes,paths}`, `circuit_breaker.{max_enforcements_per_minute,max_crashes,crash_window,budget_window}`, `uninstall_protection.enabled`, `tamper.{check_interval,report_debugger}`, `watchdog.enabled` |
| Module interface | `module.EnforcementSuspender` (`SuspendEnforcement(on bool, reason string) error`), implemented by `devicecontrol`, `dlp`, `firewall` |
| Events | no new type, no schema bump: `agent_tamper` and `agent_health` `raw_event.kind` values above (CONTRACTS.md "Agent control events") |
| Wire | none: tokens and offline codes are verified locally; rollouts only change which update notices the server sends |

---

## E. Tests and proof

- Go unit tests with `moduletest.Runtime` and `-race` for the guard (gate,
  overlay, breakers, safe mode, kill switch, protected, tokens, codes,
  tamper checks), the three suspend hooks and the registry hooks.
- Windows runner (`agent.yml`): create a throwaway service from the test
  binary, apply the DACL and recovery actions and read them back; a
  non-admin-equivalent check that `SERVICE_STOP` is denied to a restricted
  token; watchdog restarts a stopped service; `authorize-uninstall` with a
  real signed token, a wrong-device token, an expired one and a replay.
- Jest specs for every server rule (limits, decisions, waves, overrides,
  rings, health, rollback, tokens, codes, alerts).
- Local pilot (`agentctl-e2e.mjs`, Linux agent as root in its namespace,
  under systemd units with the watchdog):
  1. `kill -9` of the agent: the watchdog brings it back (agent unit with
     `Restart=no`, so only the watchdog can);
  2. that kill becomes `agent_tamper kind: agent_killed` and an alert;
  3. `authorize-uninstall` without a token is refused, with an approved
     token is allowed, and the replay is refused;
  4. safe mode on: `BLOCK_HASH` refused by the server and (sent before the
     server knew) by the agent, respond's blocklist enforcement off; off:
     enforced again;
  5. the circuit breaker trips on a fixture (device control fixture with
     more simulated blocks per minute than the policy's threshold) and
     devicecontrol goes audit-only until `RESET_CIRCUIT_BREAKER`;
  6. a staged update rolls back on injected bad health (agent killed
     repeatedly while the rollout's version is staged);
  7. a protected device refuses isolation (server refusal, and the agent's
     own refusal of a command issued before the protection was set).

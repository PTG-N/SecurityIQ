# Configuration enforcement (decision 14, batch F3)

Status: design for the `cfgenf` lane, 15 Dec 2026. This replaces
ManageEngine configuration management and Endpoint Central's
security-configuration enforcement on Quest Global internal devices. The
posture module already **checks** settings. This batch adds **enforcing**
them: a fixed catalogue of remediations, signed commands that apply and
revert them, drift re-enforcement, and the server and console around them.

## 1. Ownership: a new `config` module, not an extension of `posture`

**Choice:** a new module named `config` in
`agent/securityiq-agent/internal/modules/config/`. The posture module stays
read-only. This batch edits posture-owned code in three small, additive ways
only (section 1.2).

### 1.1 Reasons

1. **Posture's value is that it cannot change anything.** Its results feed
   compliance scoring, identity confidence and the decision gates. A module
   that both changes a setting and grades it would mark its own work. Keeping
   enforcement in another module means the grader stays read-only. It also
   means a bug in a remediation can never stop or corrupt the posture sweep.
2. **Separate failure, health and policy.** Enforcement has state (previous
   values, enforcement intents), rate limits, an approval rule for
   high-impact items, and its own failure modes (a value overridden by Group
   Policy, a reboot needed). As its own module it reports its own health,
   and the `config` policy section can switch it off (`enabled: false`)
   without touching checks. A fault in it marks only `config` failed (the
   registry already isolates modules).
3. **Rule 7 is easy to see.** Posture has no command handler. `config` owns
   exactly two commands, `APPLY_CONFIG_BASELINE` and `REVERT_CONFIG`, and
   every change starts inside one of them (section 4).
4. **Same rule, same verdict.** Verification does not need a second copy of
   the checks. `config` imports `internal/rules` and `internal/collect`, the
   packages posture uses, not the posture module. It re-runs **the same
   posture rule from the same signed bundle** against freshly collected
   fact tables. No lane module imports another.

### 1.2 What this batch changes in posture-owned code

- **New posture checks** in `agent/securityiq-agent/rules/baseline.json`,
  with IDs `EP-CFG-*`, for settings no check covered yet (SMBv1, LSA
  protection, sshd options, sysctl keys and so on). They are ordinary
  posture rules. Posture evaluates them on every sweep whether or not
  `config` is enabled.
- **New fact tables** in `internal/collect`, read-only like the others:
  `windows_hardening`, `defender_settings`, `account_policy`, `audit_policy`,
  `ssh_config`, `sysctl_hardening`, `auto_updates`, `auditd`. They read
  settings through a new shared read-only package, `internal/cfgfacts`, which
  `config` also uses to record previous values. One reader per setting means
  the check and the record of "what was there" cannot disagree.
  `collect.SweepTables(deviceID, names...)` collects only the named tables,
  so a verification does not run the whole sweep.
- **A prompt sweep after a change.** In `cmd/agent`, the `config` module gets
  a callback that is posture's `Trigger`. After a change is verified, posture
  runs a full sweep. Compliance scores change only from that real
  measurement, never from `config` saying it succeeded.

## 2. The remediation catalogue

The catalogue is Go code in `internal/modules/config/catalogue.go`, listed
in `docs/agent/CONTRACTS.md` ("Configuration remediation catalogue"). Each
entry has:

- an `id` (catalogue id syntax);
- the posture check it fixes (`check_id`, a rule in the bundle);
- its platform;
- an impact (`low` or `high`);
- `report_only` (it can only run in `audit` mode);
- its parameters, each an integer with a fixed minimum, maximum and default.

Nothing in an entry, in policy or in a command is a command line, script,
registry path, file path, sysctl name or service name. Those are constants
in the remediation's code.

Rule 1 holds:

- `TestNoGenericExecution` scans the module.
- The module's runner (`runner_unix.go`, `runner_windows.go`) runs only
  binaries from a fixed table of absolute paths, with argument lists built
  in code.
- A parameter can only be one of the declared integers, within bounds.

### 2.1 Windows

| ID | Check | Impact | Parameters | What it changes |
| --- | --- | --- | --- | --- |
| `win.firewall.profiles` | EP-FW-002 | low | — | Turns the Domain, Private and Public firewall profiles on (`netsh advfirewall set <profile> state on`, fixed arguments). It is refused when a profile's default outbound action is Block, because turning that profile on could cut off the control plane |
| `win.smb1.disabled` | EP-CFG-W-SMB1 | low | — | `LanmanServer\Parameters\SMB1 = 0` (takes full effect after the Server service restarts) |
| `win.lsa.protection` | EP-CFG-W-LSA | **high** | — | `Control\Lsa\RunAsPPL = 1` (takes effect at reboot; LSA plug-ins that are not signed stop loading) |
| `win.screen_lock.timeout` | EP-CFG-W-LOCK | low | `seconds` 60–900 (600) | Machine inactivity limit (`Policies\System\InactivityTimeoutSecs`) |
| `win.defender.realtime` | EP-CFG-W-DEFENDER | low | — | Removes a policy that turns Defender real-time protection off. Not applicable when Defender is not installed or another antivirus is registered as active |
| `win.rdp.nla` | EP-CFG-W-RDPNLA | **high** | — | `RDP-Tcp\UserAuthentication = 1` (RDP clients without NLA can no longer connect) |
| `win.guest.disabled` | EP-CFG-W-GUEST | low | — | Disables the built-in Guest account (RID 501, found by RID, not by name) |
| `win.account_policy.password` | EP-CFG-W-PWD | low | `min_length` 8–14 (12), `history` 0–24 (10), `max_age_days` 0–365 (0 = never; 1–29 refused) | Local password policy (`NetUserModalsSet` level 0) |
| `win.account_policy.lockout` | EP-CFG-W-LOCKOUT | **high** | `threshold` 5–50 (10), `duration_minutes` 15–1440 (15), `window_minutes` 15–1440 (15), window ≤ duration | Local account lockout policy (`NetUserModalsSet` level 3). The built-in Administrator stays exempt, as Windows ships it |
| `win.audit_policy.baseline` | EP-CFG-W-AUDIT | low | — | Turns on success and failure auditing for a fixed list of subcategories (`AuditSetSystemPolicy`): Logon, Logoff, Account Lockout, Special Logon, Process Creation, User Account Management, Security Group Management, Audit Policy Change, Authentication Policy Change, Sensitive Privilege Use, Security System Extension, System Integrity |
| `win.bitlocker.status` | EP-ENC-001-WIN | low | — | **Report only.** The agent never handles BitLocker keys or protectors |

### 2.2 Linux

| ID | Check | Impact | Parameters | What it changes |
| --- | --- | --- | --- | --- |
| `linux.sshd.permit_root_login` | EP-CFG-L-SSHROOT | **high** | — | Writes the drop-in `/etc/ssh/sshd_config.d/00-securityiq-permitrootlogin.conf` (`PermitRootLogin no`), checks it with `sshd -t`, then reloads sshd (never restarts it) |
| `linux.sshd.password_auth` | EP-CFG-L-SSHPWD | **high** | — | Writes the drop-in `00-securityiq-passwordauth.conf` (`PasswordAuthentication no`), with the same `sshd -t` check and reload |
| `linux.unattended_upgrades` | EP-CFG-L-AUTOUPD | low | — | On apt systems, `/etc/apt/apt.conf.d/52securityiq-unattended-upgrades` turns on periodic list updates and unattended upgrades (needs the `unattended-upgrades` package). On dnf systems, enables `dnf-automatic-install.timer` (needs `dnf-automatic`). The agent never installs packages here |
| `linux.auditd.enabled` | EP-CFG-L-AUDITD | low | — | `systemctl enable --now auditd.service` (needs auditd installed) |
| `linux.sysctl.send_redirects` | EP-CFG-L-SYSCTL-SR | low | — | `net.ipv4.conf.all.send_redirects = 0` |
| `linux.sysctl.accept_redirects` | EP-CFG-L-SYSCTL-AR | low | — | `net.ipv4.conf.all.accept_redirects = 0` |
| `linux.sysctl.accept_source_route` | EP-CFG-L-SYSCTL-SRR | low | — | `net.ipv4.conf.all.accept_source_route = 0` |
| `linux.sysctl.tcp_syncookies` | EP-CFG-L-SYSCTL-SYN | low | — | `net.ipv4.tcp_syncookies = 1` |
| `linux.sysctl.icmp_echo_ignore_broadcasts` | EP-CFG-L-SYSCTL-ICMPB | low | — | `net.ipv4.icmp_echo_ignore_broadcasts = 1` |
| `linux.sysctl.log_martians` | EP-CFG-L-SYSCTL-MART | low | — | `net.ipv4.conf.all.log_martians = 1` |
| `linux.sysctl.kptr_restrict` | EP-CFG-L-SYSCTL-KPTR | low | — | `kernel.kptr_restrict = 1` |
| `linux.sysctl.dmesg_restrict` | EP-CFG-L-SYSCTL-DMESG | low | — | `kernel.dmesg_restrict = 1` |
| `linux.sysctl.randomize_va_space` | EP-CFG-L-SYSCTL-ASLR | low | — | `kernel.randomize_va_space = 2` |
| `linux.sysctl.protected_hardlinks` | EP-CFG-L-SYSCTL-HLINK | low | — | `fs.protected_hardlinks = 1` |
| `linux.sysctl.protected_symlinks` | EP-CFG-L-SYSCTL-SLINK | low | — | `fs.protected_symlinks = 1` |

Each sysctl remediation writes the value now (`/proc/sys/...`) and keeps it
across reboots with its own file `/etc/sysctl.d/90-securityiq-<name>.conf`.
The key list is fixed. It deliberately leaves out anything that can stop a
machine booting or working (`kernel.modules_disabled`, `vm.*`, panic
settings, `net.ipv4.ip_forward` on hosts that route).

### 2.3 macOS

| ID | Check | Impact | Parameters | What it changes |
| --- | --- | --- | --- | --- |
| `mac.firewall.enabled` | EP-FW-002 | low | — | `socketfilterfw --setglobalstate on` (the application firewall filters inbound only, so the control plane is not affected) |
| `mac.gatekeeper.enabled` | EP-CFG-M-GATEKEEPER | low | — | `spctl --master-enable` |
| `mac.auto_updates` | EP-CFG-M-AUTOUPD | low | — | `/Library/Preferences/com.apple.SoftwareUpdate`: `AutomaticCheckEnabled`, `AutomaticDownload`, `CriticalUpdateInstall` = true (`defaults write`, fixed arguments) |
| `mac.screen_lock` | EP-LOCK-006 | low | — | **Report only.** Current macOS versions take the screen-lock delay only from a configuration profile (MDM). An agent-written per-user preference is ignored, so the agent reports it and does not pretend to enforce it |

## 3. Modes

Each baseline item has one mode:

| Mode | Behaviour |
| --- | --- |
| `audit` | Runs the posture check and reports pass or fail. Never changes anything. A pass→fail flip is reported once as `config_drift` (`reapplied: false`) |
| `enforce_once` | Applies when the check fails, verifies and reports. Later drift is reported once per flip (`config_drift`, `reapplied: false`, reason `enforce_once`) and is not re-applied |
| `enforce_continuous` | Like `enforce_once`. In addition, every drift check re-applies the item when its check fails, up to `max_reapply_per_hour` times per item in any rolling hour (policy, default 4). Every re-apply emits `config_drift` with `reapplied: true` and the outcome. Past the limit it emits `reapplied: false`, reason `rate_limited` (once per window), and health is `degraded` |

## 4. Commands and rule 7

`APPLY_CONFIG_BASELINE` (proto 23) has these parameters:

- `items` (kind `config_items`, required): the device's whole baseline;
- `baselineId` (catalogue id, optional): for reporting;
- `baselineVersion` (catalogue id, optional): for reporting.

`REVERT_CONFIG` (proto 24) has one parameter:

- `remediationIds` (catalogue id list, optional; empty means every change
  the agent made).

Both are signed, device-bound, expire within 15 minutes and are executed at
most once, like every command. Proto values 19–22 belong to device control
(batch F1).

`config_items` syntax:

```
items  = item *( ";" item )                       ; 1–64 items, at most 4096 bytes
item   = id "=" mode *( "," name ":" value )      ; at most 8 parameters
id     = catalogue id ([a-z0-9][a-z0-9._-]{0,127}), unique in the list
mode   = "audit" / "enforce_once" / "enforce_continuous"
name   = [a-z][a-z0-9_]{0,31}, unique in the item
value  = decimal integer, 1–9 digits, no sign
```

Example: `linux.sysctl.send_redirects=enforce_continuous;win.screen_lock.timeout=enforce_once,seconds:600`.
`command.Verifier` checks the syntax. The module checks meaning:

- **Unknown id:** the item is answered `unsupported`. An agent older than
  the server is honest about it.
- **Parameter out of bounds or undeclared:** the whole command fails and
  nothing is changed.
- **Other platform:** the item is `not_applicable`.
- **Report-only remediation in an enforce mode:** the command fails.

**Rule 7.** Every change starts in one of these two handlers. The one
exception is the drift re-apply of an `enforce_continuous` item. It
re-applies only an item that a verified `APPLY_CONFIG_BASELINE` put under
continuous enforcement, with the parameters that command signed. That
command's id and approval reference are in the persisted intent. This is
the same pattern as respond re-applying a persisted isolation at start-up.
A new `APPLY_CONFIG_BASELINE` replaces the intents. `REVERT_CONFIG`, or a
policy with `enabled: false`, stops all re-applying. Items dropped from the
baseline stop being enforced, and their values stay as they are. The agent
never reverts by itself.

### 4.1 One item, step by step

For an `enforce_*` item in `APPLY_CONFIG_BASELINE` (and for a drift
re-apply):

1. **Platform and applicability.** If the remediation's preconditions are
   missing (no sshd, Defender not active, no `unattended-upgrades`), the
   item is `not_applicable` and nothing is changed.
2. **Posture check.** If it already passes, the item is `compliant` and
   nothing is changed.
3. **Safety check** (section 5). If it refuses, the item is `failed` with
   reason `unsafe` and nothing is changed.
4. **Record the previous value.** Unless a record for this remediation
   already exists, the current value is written to the module's state file
   `<StateDir>/config-state.json` (temporary file, fsync, rename), **before**
   any change. An
   existing record is kept, so revert always restores what was there before
   SecurityIQ first changed it, not an intermediate value.
5. **Apply** with the fixed code and the item's parameters.
6. **Verify** by re-running the posture check (up to 3 tries, 2 s apart,
   for settings that a service applies asynchronously). A pass is `applied`.
   On a fail or error the recorded previous value is restored, the record
   is removed and the item is `failed` (`rolled_back: true`). A device is
   never left half-changed.
7. Emit `config_change`, and trigger a posture sweep (section 1.2).

`REVERT_CONFIG` restores each recorded value. It verifies by reading the
value back (the original usually fails the check, which is the point),
removes the record and intent, and emits `config_change`
(`outcome: reverted` or `failed`). A remediation with no record (never
changed, or already compliant when applied) answers `nothing_to_revert`.

**High-impact items need an approval reference.** The agent refuses an
`APPLY_CONFIG_BASELINE` that contains a high-impact item in an enforce mode
when the command's `approval_ref` is empty. The server issues such a command
only from an approved response action (section 6.2). The signature covers
`approval_ref`.

## 5. Safety

The catalogue leaves out anything that could cut off the control plane, lock
out every administrator, or stop the device booting. No item touches DNS,
proxy settings, routes, outbound firewall rules, boot configuration, Secure
Boot, drivers or BitLocker. On top of that, a fixed safety check runs before
each change:

| Remediation | Refused when |
| --- | --- |
| `win.firewall.profiles` | The profile's default outbound action is Block (turning it on could cut off the agent) |
| `win.account_policy.lockout` | Never below the bounds (threshold ≥ 5, duration ≥ 15 min); always high-impact |
| `linux.sshd.permit_root_login` | No administrator except root: no member of `sudo`, `wheel` or `admin` with a login shell. It would lock out every admin over SSH |
| `linux.sshd.password_auth` | No administrator (root or a member of those groups) has a non-empty `authorized_keys`, so turning off passwords would lock everyone out. Also refused when `sshd -t` rejects the result |
| sshd items | `sshd_config` does not include `sshd_config.d/*.conf` before its first `Match` block, so the drop-in would not take effect (`not_applicable`) |
| All | The posture check cannot run (rule missing from the bundle, fact table error). Fail closed: `failed`, nothing changed |

## 6. Server

### 6.1 Data (migration `1736063000000-ConfigEnforcement`, additive, FORCED RLS)

- `config_baseline`: key, name, description, version (a number that
  increases on every edit), `items` (jsonb: id, mode, params) and a SHA-256
  digest of the canonical items. It is created and edited with
  `config:write` and every change is audited.
- `config_assignment`: one baseline per device group. When the group's
  active devices exceed `CONFIG_ROLLOUT_APPROVAL_THRESHOLD` (25), the
  assignment needs approval (section 6.2).
- Per-device results, drift and history are `security_event` rows
  (`config_change` and `config_drift`), indexed by a partial index. Desired
  state against actual state is computed from the latest event per device
  and remediation, and from `agent_command` rows.

The migration `1736062000000-AgentConfigCommands` runs after device
control's `1736040000000`. It widens two type CHECKs:

- `agent_command`, with `APPLY_CONFIG_BASELINE` and `REVERT_CONFIG`;
- `response_action`, with `APPLY_CONFIG_BASELINE`.

Each new constraint lists every known type explicitly. It also keeps any
other value the constraint holds when the migration runs, so a type added
by a parallel batch is never dropped.

### 6.2 Two-person approval

- **High-impact items** go through the existing response pipeline.
  `APPLY_CONFIG_BASELINE` is an `agent_operation` in the server action
  catalogue. For a device whose baseline has high-impact items, the server
  proposes one response action per device carrying exactly the high-impact
  items. A second person approves it (separation of duties, as for
  `ISOLATE_ENDPOINT`), the eight decision gates run, and execution issues the
  command with that evaluation as `approval_ref`. `AgentCommandService.issue`
  then requires a passed, recent, single-use approval of exactly those
  parameters (`approvalParamsMatch`, SR-02), even though the Go catalogue
  marks the type as not needing approval. Low-impact items are dispatched
  directly.
- **Large rollouts.** An assignment to a group with more than the threshold
  of active devices starts as `pending_approval`. Nothing is dispatched
  until a different user with `response:approve` approves it.
  `assertSeparationOfDuties` enforces this, and a database CHECK enforces
  `approved_by <> requested_by`. The approval is bound to the baseline's
  digest and version: editing the baseline puts the assignment back to
  `pending_approval`.

### 6.3 Dispatch (reconcile)

The server issues `APPLY_CONFIG_BASELINE` to a device:

- when its assignment, or the baseline version, changes and no command with
  the same canonical items has succeeded or is open for it;
- when the device reports drift on an `enforce_continuous` item it did not
  re-apply (`reapplied: false`, for example rate-limited, or an agent
  reinstalled without its state). This happens at most once per device per
  15 minutes.

Reconcile runs after every baseline or assignment change, and every 60 s
for devices with fresh drift reports. A device that was reverted stays reverted: the
server does not send the same baseline again. It sends the baseline again
only when the baseline or the assignment changes, or when an operator
dispatches it again (**Dispatch now**).

A baseline that enforces a high-impact item goes to a device only as one
approved command holding the device's **whole** baseline. The agent
replaces its intents with each command, so splitting the baseline into an
approved part and a direct part would make one command undo the other. `REVERT_CONFIG` is an explicit action
(`config:write`, a reason required, audited). Neither command can be issued
through the generic `POST devices/:id/commands` route.

## 7. Console

**Configuration** (`/configuration`, `endpoint:read` to view):

- baselines with an editor (`config:write`): catalogue items with mode and
  bounded parameters;
- assignments with their approval state;
- per-device compliance: desired against actual, where an item counts as
  compliant **only when the agent's post-check passed**;
- drift history;
- enforcement results;
- a revert action with a reason.

## 8. Limits (honest)

- **Windows:** the code paths were run in the Windows CI job (a GitHub
  Windows Server VM, as administrator). Apply, verify and revert were run
  for the registry, account policy and audit policy remediations. No run on
  a Quest Global Windows 10/11 laptop yet.
- **macOS:** the remediations run as root. The macOS CI job runs as a normal
  user, so only the read side (fact tables) is exercised there.
  `mac.screen_lock` is report-only (section 2.3). No real Mac run yet.
- **Linux:** the local-pilot end-to-end test runs the real agent as root on
  the CI runner. It applies, verifies, re-enforces after drift, and reverts
  a sysctl item. sshd, auditd and unattended-upgrades are covered by unit
  tests against a temporary root, not end to end.
- **Group Policy, MDM and configuration profiles win.** When a domain GPO or
  an MDM profile sets the same value, the agent's change does not stick.
  Verification fails, the change is rolled back, and the item reports
  `failed`. The agent does not fight GPO.
- `SMB1` and `RunAsPPL` take full effect after a service restart or reboot.
  The check reads the configured value, and the result says a reboot is
  needed. The agent never reboots.

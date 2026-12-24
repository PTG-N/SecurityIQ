# App Control: block unapproved programs before they run (SME EPP-01)

**Status:** design, 24 Dec 2026, lane `appctl` (branch `lane/appctl`).
Written before the code; where they disagree the code wins and this file is
then the bug. Decision 17, gap 3.

**Requirement (SME design v1.3, Appendix A, EPP-01):**
1. App Control policies are created and assigned from the console.
2. Audit mode records what would have been blocked without blocking.
3. Enforce mode stops an unapproved program before it runs, while the
   standard business applications keep working.
4. Removing a policy returns the laptop to its previous state.

Verified by: lab test on each supported Windows edition; compatibility suite.

SME section 5 places the "App control manager" in **user mode**: it applies
Windows App Control policies from the console, audit first, then enforce.
The "Blocking a program" flow (pages 9 and 11) has two checks: App Control,
then the driver plus scan engine. This lane builds the first check. The
driver hold (EPP-03) is not built (decision 17); kill-on-detect after start
(EPP-02) stays with `prevent` and `respond`.

## 1. What is used

Windows **App Control for Business** (formerly WDAC, Windows Defender
Application Control) is the code-integrity policy engine built into
Windows. The kernel checks every executable, DLL and driver against the
active policies before it is mapped. SecurityIQ adds no driver and no
hook: the agent only deploys a policy file through the supported Windows
tools, and reads the CodeIntegrity event log.

Nothing here is an open-source tool; App Control is part of Windows.

## 2. Ownership

| Path | What |
| --- | --- |
| `agent/securityiq-agent/internal/modules/appcontrol/` | New agent module `appcontrol` (not an extension of `software`: that module manages installs and reports allow/deny drift of installed packages; this one is a pre-execution control with its own policy, commands and guardrails) |
| `services/security-api/src/modules/agent-control/app-control/` | Server: typed policy model, the WDAC XML compiler, policies, rollouts, device status, events, suggestions |
| `services/security-api/src/migrations/*AppControl*.ts` | Additive migrations |
| `apps/security-web/src/app/app-control/`, `src/lib/app-control.ts` | Console page |
| `deploy/local-pilot/ci/appctl-e2e.mjs`, `scope-appctl.mjs` | Pilot proof |

Small edits outside these folders, each listed in the lane report:
contracts (`events`, `command`, proto, `CONTRACTS.md`), the guard
(`internal/guard`: one feature, one module, the enforce-only gate), the
patch runner allow-list (one binary: `CiTool.exe`), `cmd/agent/modules.go`
(one line), `agent-policy.service.ts` (section list), the server catalogue,
`agent-guard/guard-core.ts` and `guard.service.ts` (feature and enforce-only
protected check), `agent-control.module.ts`, `Shell.tsx`, `e2e.mjs`, the
workflows, the coverage map, `REPLACEMENT-PLAN.md`.

## 3. Policy model (server, typed data only)

An admin edits a **policy**: typed rules, never XML. The API refuses any
field it does not know.

```json
{
  "policy_key": "pilot-laptops",
  "name": "Pilot laptops",
  "mode": "audit",
  "allow": {
    "publishers": [{"id": "zoom", "issuer_cn": "DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1",
                    "issuer_tbs_sha256": "<64 hex>", "publisher_cn": "Zoom Video Communications, Inc.",
                    "product_name": "Zoom Meetings", "file_name": "Zoom.exe", "min_version": "5.0.0.0"}],
    "hashes": [{"id": "inhouse-tool", "sha256": "<64 hex Authenticode SHA-256>", "file_name": "tool.exe", "note": "Finance macro tool"}],
    "paths": [{"id": "pf-acme", "path": "%OSDRIVE%\\Program Files\\Acme\\*"}]
  },
  "deny": {
    "publishers": [{"id": "anydesk", "issuer_cn": "...", "issuer_tbs_sha256": "<64 hex>", "publisher_cn": "philandro Software GmbH"}],
    "hashes": [{"id": "old-putty", "sha256": "<64 hex>", "file_name": "putty.exe"}]
  }
}
```

| Field | Rule |
| --- | --- |
| `policy_key` | `[a-z0-9][a-z0-9._-]{0,63}` |
| `mode` | `audit` or `enforce` |
| `allow.publishers[]` | ≤ 128. `issuer_tbs_sha256` (64 lowercase hex, the TBS hash of the issuing CA certificate as App Control identifies it; CodeIntegrity event 3089 reports it as `IssuerTBSHash`), `issuer_cn` (display, ≤ 256 printable), `publisher_cn` (leaf certificate CN, required, ≤ 256 printable, no `"`, `<`, `>`, `&`), optional `product_name`, `file_name` (bare name, no path), `min_version` (`a.b.c.d`, each 0–65535). `file_name` and `product_name` need `min_version` or stand alone; App Control matches `FileName` against the original file name in the version resource |
| `allow.hashes[]` | ≤ 500. `sha256`: the **Authenticode** SHA-256 of the PE image, as CodeIntegrity events 3076/3077 report it (`SHA256 Hash`); not the flat file hash. Optional `sha1` (the Authenticode SHA-1, `SHA1 Hash`; compiled as a second rule, as Windows' own hash rules carry both; suggestions fill it), `file_name`, `note` (display only) |
| `allow.paths[]` | ≤ 64. Must start with `%OSDRIVE%\Program Files\`, `%OSDRIVE%\Program Files (x86)\` or `%WINDIR%\`, and may end in `\*`. No `..`, no other wildcards, no user-writable places (`Users`, `ProgramData`, `Temp`, `Downloads`, `AppData`). App Control also checks at run time that the folder is writable by administrators only (runtime FilePath rule protection stays on) |
| `deny.publishers[]` | ≤ 64, as allow; may not name a Microsoft root or a publisher CN containing `Microsoft` |
| `deny.hashes[]` | ≤ 500, as allow |
| `id` (every rule) | `[a-z0-9][a-z0-9._-]{0,63}`, unique in the policy |

The limits keep the compiled section under 200 KiB, its share of the
256 KiB signed agent policy document; the server refuses a policy whose
compiled section is larger.

**Base template (always present, cannot be edited or removed):**

- Windows and every program signed by a Microsoft root: the well-known
  roots `04`, `05`, `06`, `07`, `08` (Microsoft Product Root 1997, 2001,
  2010, Standard Root 2011, Code Verification Root 2006), the same signers
  Microsoft's `AllowMicrosoft` template uses, minus the test and flighting
  roots.
- **Kernel mode is not restricted:** the kernel-mode scenario (131) has a
  single allow-all rule. SecurityIQ never blocks a driver (rule "never block
  Windows or drivers"). Microsoft's own vulnerable-driver block list is a
  separate Windows policy and is untouched.
- The SecurityIQ agent: `%OSDRIVE%\Program Files\SecurityIQ\*` (the agent
  and its watchdog) and `%OSDRIVE%\ProgramData\SecurityIQ\*` (staged signed
  updates, state). Both folders have protected ACLs (SYSTEM full,
  Administrators read; AGENT-CONTROL-GUARDRAILS.md A.1), so the runtime
  path protection accepts them. Deny rules can never match these (the
  compiler refuses a deny whose `file_name` is the agent's) and the agent
  refuses to apply a policy in which its own executable is not covered by
  one of these two path rules (8.1).
- Rule options: `Enabled:Unsigned System Integrity Policy`, `Enabled:UMCI`,
  `Enabled:Advanced Boot Options Menu`, `Enabled:Boot Audit On Failure`,
  `Enabled:Update Policy No Reboot`, `Enabled:Allow Supplemental Policies`,
  `Disabled:Script Enforcement`, and `Enabled:Audit Mode` in audit mode.
  `Disabled:Script Enforcement` is deliberate: EPP-01 is about programs.
  With script enforcement on, App Control would put PowerShell into
  Constrained Language mode for every script not allowed by the policy,
  which breaks login scripts and management tooling. Script control is a
  later step and needs its own audit period.

**Two policy files, one SecurityIQ-owned pair of IDs** (multiple-policy
format, so other App Control policies on the device are never touched):

| File | PolicyID | Holds |
| --- | --- | --- |
| Base | `{B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A11}` | Base template, deny rules, the mode |
| Supplemental | `{B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A12}`, BasePolicyID = the base | The admin's allow rules (publishers, hashes, paths) |

Deny rules must live in the base (App Control ignores denies in a
supplemental). The supplemental is omitted when there are no allow rules.
Approving suggested rules changes only the supplemental's rules, but both
files are always delivered and applied together under one section hash.

App Control evaluates every active **base** policy: a program must be
allowed by all of them (Windows ships none on managed editions; Smart App
Control on consumer Windows 11 would be another). Supplemental policies
widen only their own base.

**Assignment** is per device group, exactly as the firewall: a rollout
puts the compiled section into that group's signed agent policy and sends
`APPLY_APP_CONTROL_POLICY` to every device of the group.

## 4. Compiling: where and why (rule 1)

The two options were:

- (a) compile typed policy → XML → binary on the server, in TypeScript;
- (b) compile typed policy → XML on the server, binary on the device with
  Windows' own `ConvertFrom-CIPolicy` (ConfigCI module), deploy with
  `CiTool.exe` or the CodeIntegrity WMI provider.

**Chosen: (b).** Reasons:

1. The binary `.cip` format is not documented by Microsoft. A home-grown
   compiler that is subtly wrong produces a policy that Windows refuses or,
   worse, interprets differently from the XML the console shows. Windows'
   own converter cannot disagree with Windows.
2. The XML is documented (`SiPolicy` schema) and readable in review and in
   the console, and the agent can check it field by field (8.1).
3. Rule 1 holds: **no argument reaches a process from the server.**
   - The server compiles the XML from typed, validated fields with a fixed
     template; strings are XML-escaped and validated against closed
     character sets first.
   - The agent does not hand the server's text to Windows. It parses the
     XML with a strict parser that knows only the schema subset of section
     3 (unknown element or attribute: refused), checks every value, checks
     the safety invariants (8.1), then **writes its own canonical XML from
     the parsed structure** into its state directory. That file, not the
     server's bytes, is what Windows converts.
   - Process starts go through the reviewed patch runner allow-list
     (`internal/modules/patch/runner`): `powershell.exe` from System32 with
     `-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File
     <embedded appcontrol.ps1> <mode> <path> [<path>]`, and `CiTool.exe`
     from System32 with `--update-policy <path> -json`, `--remove-policy
     {GUID} -json` or `-lp -json`. `mode` is one of four constants; every
     path is the module's own state directory plus a fixed file name
     (`{GUID}.xml`, `{GUID}.cip`) or the fixed
     `%windir%\System32\CodeIntegrity\CiPolicies\Active\{GUID}.cip`; the
     GUID is one of the two compiled-in IDs. The script is embedded in the
     agent binary, written to the state directory and kept write-locked
     while PowerShell runs it (the patch module's `lockedfile`, SR-06).
     Paths are refused if they contain anything outside
     `[A-Za-z0-9 :\\._{}()-]`.

**Edition support (the SME asks to confirm the estate):**

| Windows | App Control policies | Multiple-policy format | ConfigCI cmdlets | Apply without reboot | Remove without reboot |
| --- | --- | --- | --- | --- | --- |
| Windows 10 1903+ Pro / Enterprise / Education | yes | yes | yes | yes (WMI refresh) | no: removal takes effect at the next restart; SecurityIQ first switches the policy to audit so nothing is blocked meanwhile |
| Windows 11 21H2 | yes | yes | yes | yes (WMI refresh) | as above |
| Windows 11 22H2, 23H2 | yes | yes | yes | yes (`CiTool`) | restart needed (audit first, as above) |
| Windows 11 24H2+ ("2024 update") | yes | yes | yes | yes (`CiTool`) | yes (`CiTool --remove-policy`) |
| Windows Server 2022 | yes | yes | yes | yes (WMI refresh) | restart needed |
| Windows Server 2025 | yes | yes | yes | yes (`CiTool`) | yes |
| Windows 10 before 1903, Server 2016/2019 | single policy only | **no** | yes | — | — |
| Home editions | policies work | yes | **no** (cmdlets absent) | — | — |

The module reports `unsupported` (with the reason) on builds before 18362
(1903), on Server 2016/2019, and where the ConfigCI module is missing
(Home). It never falls back to the single-policy `SiPolicy.p7b`, which
would replace a policy SecurityIQ does not own. Microsoft's references:
"App Control for Business feature availability", "Deploy App Control
policies with script", "Remove App Control policies", "CiTool commands".

## 5. Agent module `appcontrol` (Windows; standard library; user mode)

### 5.1 Policy section `appcontrol`

The server writes it; admins never do. Unknown keys are refused.

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `false` | `false` (or no section): `APPLY_APP_CONTROL_POLICY` fails; a policy in force stays until `REMOVE_APP_CONTROL_POLICY` |
| `mode` | `audit` | `audit` or `enforce`; must match the base XML's `Enabled:Audit Mode` option |
| `policy_key` | `""` | Display; `[a-z0-9][a-z0-9._-]{0,63}` |
| `policy_version` | — | `a.b.c.d` (each 0–65535); must equal both files' `VersionEx` |
| `base_xml` | — | Required when enabled: the base policy, ≤ 1 MiB |
| `supplemental_xml` | `""` | The supplemental policy, ≤ 2 MiB, or empty |
| `event_rate_per_minute` | 120 | 10–1000: cap on `app_control_event` events per minute; beyond it one summary per minute |

The section's SHA-256 (exact signed bytes, as every policy section) is
what `APPLY_APP_CONTROL_POLICY` names.

### 5.2 Commands (rule 7)

| Command | Params | Effect |
| --- | --- | --- |
| `APPLY_APP_CONTROL_POLICY` | `policySha256` (sha256, required), `mode` (`audit`/`enforce`, required: must equal the section's mode), `guardOverride` (optional) | Apply the verified candidate section with that hash. Waits up to 5 minutes for the section if the command arrives first (as the firewall). Reversible by `REMOVE_APP_CONTROL_POLICY` |
| `REMOVE_APP_CONTROL_POLICY` | — | Remove SecurityIQ's two policies; nothing else |

No decision-gate approval at the agent; the server requires a second
person for enforce mode and for rollouts above N devices (section 6). The
generic command route refuses both: they are issued only by a rollout.

The device changes only in: the two handlers (including the rollback
that is part of an apply) and the guardrail suspension (5.5). Nothing is
re-applied at start: if Windows lost the policy (break-glass, a restored
image, a local administrator), the module reports `app_control_status`
`lost`, drops its record and waits for a new command (checked at start and
every 5 minutes).

### 5.3 Apply

1. Parse the section; parse both XML documents strictly (8.1); check the
   invariants; build canonical XML from the parsed structures.
2. Write `<state>/appcontrol/{GUID}.xml` for each file; convert each with
   `appcontrol.ps1 convert <xml> <cip>`; refuse an empty or oversized
   output.
3. Before the first apply, record what was there before: the list of
   active policies (`CiTool -lp -json`, or the files present in the
   `Active` folder) into `previous.json`. EPP-01.4: SecurityIQ's IDs were
   absent before; removing them returns the device to that list. If either
   SecurityIQ ID is already active and the module has no record of
   applying it, the apply is refused (someone else deployed it).
4. Deploy base, then supplemental: `CiTool --update-policy` where
   `CiTool.exe` exists, otherwise copy to the `Active` folder and
   `appcontrol.ps1 refresh <file>` (WMI
   `PS_UpdateAndCompareCIPolicy.Update`).
5. Verify: the policy list shows both IDs with the expected mode
   (CiTool), or the files are in place (WMI path). Failure: roll back to
   the previously applied record, or remove both if there was none.
6. Record `applied.json` {section bytes, hash, command id, mode, time} and
   emit `app_control_status` `applied`.

### 5.4 Remove

1. If the policy in force is enforcing, first deploy its audit variant
   (same IDs, `Enabled:Audit Mode` added, built by the agent from the
   applied record), so nothing is blocked from this moment on every
   Windows version.
2. Supplemental, then base: `CiTool --remove-policy {GUID}`; without
   CiTool, delete `Active\{GUID}.cip` (only these two names, never a
   wildcard).
3. Where Windows needs a restart to unload (section 4 table), health says
   `removed, restart pending` and `app_control_status` `removed` carries
   `restart_required: true`. The audit variant blocks nothing until then.
4. Delete `applied.json` and the module's files. The device's policy list
   is then the `previous.json` list again.

### 5.5 Guardrails (decision 16)

- **New feature** `app_control` in the guard (agent and server), turned
  off by safe mode, the `app_control` kill switch, and the circuit breaker
  of module `appcontrol`.
- **Suspension = audit mode.** `appcontrol` implements
  `module.EnforcementSuspender`. Suspended while an enforce policy is in
  force, it deploys the audit variant of the applied record (built on the
  device from the verified record; never anything new) and keeps the
  record. Resumed, it re-applies the record. 16a holds: suspension only
  removes enforcement, never adds a rule. Audit-mode policies are left
  as they are.
- **Breaker:** every `app_control_event` with `response_status: blocked`
  counts as an enforcement for the guard's per-module breaker
  (`agentctl.circuit_breaker.max_enforcements_per_minute`, default 60).
  Above it the breaker trips, the module drops to audit, and only
  `RESET_CIRCUIT_BREAKER` re-arms it. A crash loop trips it too.
- **Protected devices:** `APPLY_APP_CONTROL_POLICY` with `mode: enforce`
  is refused on a protected device (agentctl protected list, domain
  controllers) without `guardOverride`, at the server (two-person override)
  and again on the agent. Audit mode is not gated.
- While suspended, an `APPLY` in enforce mode fails; audit applies.
- `REMOVE_APP_CONTROL_POLICY` is never gated (it only removes).

### 5.6 Health

Health detail names: the active policy key, mode (`audit`, `enforce`, or
`audit (suspended: <reason>)`), section hash (short), policy version, the
method (`citool` or `wmi`), and `restart pending` where it applies. The
heartbeat's module health is what the console's device status reads.

### 5.7 Events

The module polls `Microsoft-Windows-CodeIntegrity/Operational` every 5 s
with `EvtQuery` (wevtapi.dll, standard library `syscall`) from the last
record id it saw (persisted), and only for events whose `PolicyID` is one
of SecurityIQ's two IDs (another policy's audits are not ours to report):

| Event | Meaning | SecurityIQ event |
| --- | --- | --- |
| 3076 | Audit: would have been blocked | `app_control_event`, `response_status: detected`, severity `low` |
| 3077 | Enforce: blocked | `app_control_event`, `response_status: blocked`, severity `medium` |
| 3089 | Signature details for a 3076/3077 (correlated by `ActivityID`) | merged into that event's `raw_event.signers` (publisher CN, issuer CN, issuer TBS hash) |
| 3099 | Policy activated | `app_control_status` `activated` |

3033/3034 (signing-level failures) carry no policy ID and are not
collected in this version.

`app_control_event` (new, schema 2.11.0) requires `file.file_path`:
`file.file_path` (the blocked file, converted from the NT device path),
`file.file_hash` stays empty (App Control reports the Authenticode hash,
not the file hash), `process` (the requesting process path and name), and
`raw_event` with `sha256_authenticode`, `sha1_authenticode`, `policy_id`,
`policy_name`, `mode`, `event_id`, `signers[]`, `original_file_name`,
`product_name`, `file_version`, `requested_signing_level`,
`validated_signing_level`, `status`.

`app_control_status` (new) has `raw_event.state` one of `applied`,
`refused`, `failed`, `rolled_back`, `removed`, `suspended`, `resumed`,
`activated`, `lost` (a policy we applied is no longer active),
`rate_limited` (summary of events over the cap), with
`policy_sha256`, `mode`, `method`, `restart_required`, `reason`.

Rate limit: `event_rate_per_minute` (default 120); events over it are
counted into one `rate_limited` summary per minute. The default is above
the breaker's default threshold (60 blocks a minute), so the breaker trips
before the cap drops block events; keep it that way when changing either.

## 6. Server

Module `agent-control/app-control/`, capability `config:read` to view and
`config:write` to edit and request, `response:approve` to approve; every
change audited (`app_control.*`).

| Route | What |
| --- | --- |
All under `/api/v1/agent-control/admin/app-control` (next to the host
firewall's `admin/firewall`); reads need `endpoint:read`.

| Route | What |
| --- | --- |
| `GET policies`, `GET policies/:key` | Policies with mode, rule counts and the compiled hash |
| `PUT policies/:key` | Save typed policy (validated, compiled, version bumped; `config:write`) |
| `GET policies/:key/compiled` | The compiled base and supplemental XML (read-only preview) |
| `GET rollouts` | Rollouts |
| `POST rollouts` | Request apply/remove for a group (`config:write`) |
| `POST rollouts/:id/approve`, `reject` | Second person (`response:approve`, never the requester) |
| `POST rollouts/:id/dispatch` | Re-issue to devices not in sync (`config:write`) |
| `GET devices` | Per-device status: module health, last `app_control_status`, counts of audits and blocks in 24 h |
| `GET events` | `app_control_event` list (filter: device, mode `audit`/`enforce`, since hours) |
| `GET suggestions` | Proposed allow rules from audit events (below) |
| `POST policies/:key/suggestions/accept` | Add the chosen suggestions as allow rules (new policy version, audited; `config:write`) |

**Two-person rule:** a rollout needs a different person's approval when it
applies an **enforce** policy (any number of devices) or reaches more than
`SINGLE_PERSON_MAX_DEVICES` (5) devices. Removal of more than 5 devices
needs approval too. Enforced by CHECK constraints, not only code.

**Protected devices:** when an enforce rollout dispatches, the agent-guard
command guard refuses devices that are protected without an approved
override; the rollout's dispatch summary lists them.

**Suggestions:** from `app_control_event` rows of the last N days (default
14, max 30) in **audit** mode, grouped by signer, else by Authenticode
hash: a signed file proposes a publisher rule (issuer TBS hash + publisher
CN + original file name, no version floor), an unsigned one a hash rule.
Each suggestion shows how many devices and events it covers and the
example paths. Nothing is added until an admin accepts it; accepting
creates a new policy version, which still needs a rollout.

**Event store (lane pipeline, EVENT-PIPELINE.md):** `app_control_event`
and `app_control_status` are signal events, not raw telemetry, so in
pipeline mode they are still written to PostgreSQL `security_event` (and
copied to ClickHouse); the App Control views read PostgreSQL.

**Migrations (additive, forced RLS):** `app_control_policy`,
`app_control_rollout` (two-person CHECKs), an index on `security_event`
for the two new event types, the widened `agent_command` type CHECK, and
the widened kill-switch feature CHECK (`app_control`).

## 7. Console

`/app-control`: tabs Policies (rule editor for publishers, hashes, paths,
deny; mode), Compiled (read-only XML), Rollouts (request, approve,
reject), Devices (mode, hash, health, audits/blocks 24 h), Events (audit
"would have been blocked" and enforce "blocked"), Suggestions (accept into
a policy). No open-source tool names.

## 8. Safety

### 8.1 What the agent checks before applying (fail closed)

- The section came in the signed agent policy (the agent's existing
  signature check over the whole document) and its SHA-256 equals the
  command's `policySha256`; the command itself passed `command.Verifier`.
- Strict XML: only the elements and attributes of section 3; namespace
  `urn:schemas-microsoft-com:sipolicy`; `PolicyType` `Base Policy` /
  `Supplemental Policy`; `PolicyID` and `BasePolicyID` exactly the two
  compiled-in IDs; `PlatformID` the Windows platform GUID; options only
  from the closed set of section 3 (supplemental: only
  `Enabled:Unsigned System Integrity Policy`); hashes 64 hex; paths as
  section 3; every ID reference resolves; at most the sizes of 5.1.
- Base invariants: the five Microsoft root signers are allowed in the
  user-mode scenario; the kernel scenario has exactly the allow-all rule;
  the two SecurityIQ path rules are present; no `Deny` rule is a path, a
  wildcard, or a well-known Microsoft root; no deny signer has a
  `CertPublisher` containing `Microsoft`; `Disabled:Script Enforcement`
  and `Enabled:Boot Audit On Failure` are set; `Enabled:Audit Mode`
  present iff the section mode is audit.
- The agent's own executable path is under one of the two SecurityIQ path
  rules; otherwise an enforce apply is refused ("the policy would block
  the agent").
- Unsigned, broken or unparsable: refused, reported as
  `app_control_status` `refused` and in `PolicyAck.module_errors`.
- Windows validates again: `ConvertFrom-CIPolicy` checks the XML against
  Microsoft's own schema and refuses invalid policies.

### 8.2 What is never blocked

Windows and Microsoft-signed code (template); all drivers (kernel scenario
allow-all); the agent, its watchdog and its staged updates (path rules,
self-check); the management channel (App Control does not filter network
traffic, and the agent process is allowed).

### 8.3 Break-glass (offline)

For a laptop that cannot reach the console and cannot run a program it
needs, an administrator at the device:

1. Boots normally and runs, elevated, the shipped script
   `release-app-control-breakglass.ps1` (next to the isolation
   break-glass in the agent kit). It removes exactly the two SecurityIQ
   policy IDs: `CiTool --remove-policy {ID} -json` where CiTool exists,
   otherwise deletes `C:\Windows\System32\CodeIntegrity\CiPolicies\Active\{ID}.cip`
   for the two IDs only, and says whether a restart is needed. It leaves a
   record in `C:\ProgramData\SecurityIQ\appcontrol-breakglass.json`, a
   log under `C:\Windows\Logs\SecurityIQ\` and an Application log event
   (9111/9112/9113). The agent notices its policy is gone, reports
   `app_control_status` `lost` and does not re-apply until a new command.
2. If Windows itself does not boot (should not happen: kernel mode is not
   restricted and `Enabled:Boot Audit On Failure` drops to audit on a
   boot-critical failure), the `Enabled:Advanced Boot Options Menu` option
   lets the administrator reach the recovery environment and delete the
   same two files from `\Windows\System32\CodeIntegrity\CiPolicies\Active\`.

The script (`scripts/windows/release-app-control-breakglass.ps1`, copied
into the local-pilot agent kit) is idempotent, touches nothing else, and is
referenced in `DEPLOY-INTERNAL.md` section 7. Running it is reported, not
prevented.

## 9. Tests

- Unit (all OSes, `-race`): section parsing, strict XML parser and
  canonical writer, invariants (every refusal), audit variant, module
  apply/remove/rollback/suspend with a fake backend and
  `moduletest.Runtime`, event parsing from real CodeIntegrity samples,
  guard gate. Server: compiler (golden XML), input validation, two-person
  CHECKs, suggestions, rollouts.
- GitHub Windows runner (`agent.yml`, `windows-latest`): build the agent,
  compile a policy with the server compiler, then with the real module and
  backend: apply audit, run an unsigned test program → see a 3076 event as
  an `app_control_event` `detected`; apply enforce → the test program is
  blocked (3077, `blocked`) while `whoami.exe` (Microsoft-signed) runs;
  remove → the program runs again (where the runner's build needs a
  restart for removal, the test checks the audit variant is active and
  the program runs). If the runner cannot apply App Control policies, the
  job says so plainly and runs everything up to the deploy step.
- Local pilot (Linux): the agent built with `-tags appctlfixture` uses a
  file-backed fixture backend that records applied policies and lets the
  CI write fake CodeIntegrity events. Proves policy save, compile,
  rollout with approval, apply on the agent, device status, audit events,
  suggestions, accept, enforce rollout, block events, remove.

## 10. Limits (honest)

- No driver hold (EPP-03): App Control is the only pre-execution check.
- Script enforcement is off (section 3).
- Publisher rules need the issuer TBS hash; the console fills it from
  audit events (3089). Typing one by hand needs `Get-AuthenticodeSignature`
  and a TBS computation, which the console does not do.
- A local administrator can remove the policy (break-glass is exactly
  that); it is reported, not prevented (user mode).
- Removal needs a restart before Windows 11 24H2 / Server 2025.
- Home edition and pre-1903 Windows are unsupported.
- Proven on a disposable GitHub Windows runner only; not yet on a pilot
  laptop or the SME's compatibility suite.

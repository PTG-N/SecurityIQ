# Proposal (patch lane): `patch` and `software` policy sections, patch catalogue ids, registration

**Status (core round 6, 9 Dec 2026):** APPLIED. §1 registration is in `cmd/agent/modules.go`. §2 and §6 are copied into `docs/agent/CONTRACTS.md` ("Policy sections", `patch` and `software`), checked against `patch/policy.go` and `software/software.go`; `TestPolicyKeysDocumented` keeps them in step. Differences from the text below: `timezone` also accepts `local`; unknown keys are ignored, not refused. §7 done (module row, `policy_drift` from `software`). §3–5 (ids, classifications, `patch_status`) stay here as the reference CONTRACTS.md links to.

Code: `agent/securityiq-agent/internal/modules/patch/`,
`agent/securityiq-agent/internal/modules/software/`.

## 1. Registration

Add to `laneModules()` in `cmd/agent/modules.go`:

```go
import (
	"github.com/securityiq/agent/internal/modules/patch"
	"github.com/securityiq/agent/internal/modules/software"
)

return []module.Module{patch.New(), software.New()}
```

`patch` handles `INSTALL_PATCHES`. `software` handles no command yet (see
`patch-software-commands.md`). Both report `unsupported` when no provider
binary is found (e.g. a Linux host with neither apt-get nor dnf).

## 2. `patch` policy section

```json
"patch": {
  "assess_interval_minutes": 240,
  "timezone": "Asia/Kolkata",
  "maintenance_windows": [
    {"days": ["sat"], "start": "22:00", "end": "04:00"},
    {"days": ["wed"], "start": "13:00", "end": "14:30"}
  ],
  "auto_approve": {"classifications": ["security", "critical"], "min_severity": "high"},
  "approved_ids": ["kb890830", "apt-tzdata-*"],
  "excluded_ids": ["apt-linux-image-*", "kb5032190"],
  "reboot": "never",
  "dry_run": false,
  "install_timeout_minutes": 120
}
```

| Field | Type | Default | Rules |
| --- | --- | --- | --- |
| `assess_interval_minutes` | int | 240 | Clamped to 30–10080. Each run is jittered ±20 %, skipped (retried in 10 min) when the resource governor refuses. The first run is 30 s–3 min after start. |
| `timezone` | string | device local | IANA name. Unknown name rejects the section. |
| `maintenance_windows` | array | none | `days`: `mon`…`sun` (full names accepted) or `"*"`. `start`/`end`: `HH:MM`, 24-hour; `end` may be `24:00`. `end` ≤ `start` means the window runs past midnight into the next day; `days` names the day it starts. `start == end` is rejected. **No windows means every install is refused.** |
| `auto_approve.classifications` | array | `["security","critical"]` | Values from the classification list below. |
| `auto_approve.min_severity` | string | `low` | `low`, `medium`, `high`, `critical`. |
| `approved_ids` | array | `[]` | Catalogue ids, or a prefix ending in `*`. Installable whatever their classification. |
| `excluded_ids` | array | `[]` | Same syntax. Never installed, even if approved. Wins over everything. |
| `reboot` | string | `never` | `never` or `if_required_in_window`. Anything else rejects the section. |
| `dry_run` | bool | false | Every provider simulates only (apt `-s`, dnf `--assumeno`, WUA search only, softwareupdate re-list). No reboot. |
| `install_timeout_minutes` | int | 120 | Clamped to 10–480. Bounds one install transaction. |

An invalid section is rejected as a whole (reported in the policy ack) and
the previous policy stays in force. A missing section means the defaults:
the agent assesses but can never install, because there is no window.

**Auto-approval never makes the agent install on its own** (rule 7: no
device mutation outside a command handler). It does two things:

1. `INSTALL_PATCHES` may install an id only if it is in `approved_ids` or
   matches `auto_approve`, and is not in `excluded_ids`.
2. Each update in `patch_status` carries `eligible: true|false`, so the
   control plane can schedule an `INSTALL_PATCHES` for the eligible set.

### INSTALL_PATCHES behaviour

1. Outside every window → `failed`, detail `outside maintenance window; next
   window opens <RFC 3339>`, `output.reason = "outside_maintenance_window"`,
   `output.next_window` (UTC). The server should reschedule for that time.
2. Another install running → `failed`, `output.reason = "busy"`.
3. The latest assessment is used if under 24 h old, else the agent
   re-assesses first.
4. Each id: not in the assessment → `not_missing` (no action, not a failure);
   excluded / not approved / ambiguous → `refused`. **If any id is refused,
   nothing is installed** and the command fails.
5. Approved ids are installed in one provider transaction, pinned to the
   exact assessed version (apt `pkg=version`, dnf NEVRA, WUA UpdateID).
6. After a real install the agent re-assesses (emits a `post_install`
   assessment) and uses it to verify outcomes the provider could not
   attribute per package.
7. Reboot only if `reboot = if_required_in_window`, a reboot is required,
   and the window is still open: `shutdown -r +5` / `shutdown.exe /r /t 300`.
8. One `patch_status` event with `command_id` and `raw.kind = "install"`.

Per-id outcome statuses: `installed`, `simulated`, `failed`, `not_missing`,
`refused`. `Result.output`: `provider`, `dry_run`, `assessed_at`,
`outcomes[] {id, status, detail?, reboot_required?}`, `reboot_required`,
`reboot_scheduled`, `reboot_note?`, `window_closes`.

The install runs on the module's context, not the command's; see
`patch-command-deadline.md`.

## 3. Catalogue ids

All ids match the command catalogue regex `^[a-z0-9][a-z0-9._-]{0,127}$`.
Mapping (`patch.CatalogID`): lower-case, every character outside
`[a-z0-9._-]` becomes `_`, parts joined with `-`; over 128 characters →
first 111 characters + `-` + 16 hex of SHA-256 of the full id.

| Source | Id | Example |
| --- | --- | --- |
| Windows Update, one KB | `kb<number>` | `kb5032190` |
| Windows Update, no/multiple KB, or KB shared by two missing updates | `wu-<UpdateID>` | `wu-b7c8d9e0-2222-4333-8444-555566667777` |
| apt | `apt-<package>-<candidate version>` | `apt-openssl-3.0.2-0ubuntu1.15`, `apt-bind9-host-1_9.18.18-0ubuntu0.22.04.2` |
| dnf | `dnf-<name>-<[epoch:]version-release>.<arch>` | `dnf-openssl-libs-1_3.0.7-25.el9_3.x86_64` |
| softwareupdate | `mac-<label>` | `mac-macos_sonoma_14.2-23c64` |

Ids that still collide on one device are reported with `ambiguous: true`
and are never installed.

## 4. Classifications and severity

`security`, `critical`, `definition`, `rollup`, `update`, `feature`,
`driver`, `upgrade`, `tool`, `other`.

| Source | Classification | Severity |
| --- | --- | --- |
| WUA | classification category GUID (language-independent); Type 2 → `driver` | MsrcSeverity Critical/Important/Moderate/Low → critical/high/medium/low; else security→high, critical/rollup→medium, others low |
| apt | `security` if any origin is a `*-security` pocket, else `update` | security → high, else low (apt has no vendor rating) |
| dnf | `security` if `dnf updateinfo list --security` covers the package | advisory Critical/Important/Moderate/Low → critical/high/medium/low (highest wins) |
| softwareupdate | `security` for Security Responses/XProtect/MRT/Gatekeeper; `upgrade` for a new macOS major; else `update` | security high; recommended restart updates medium; else low |

## 5. `patch_status` event (`raw`)

Assessment (one per run; severity = highest missing update, `info` if none):

```json
{"kind": "assessment", "reason": "scheduled|pre_install|post_install",
 "provider": "wua|apt|dnf|softwareupdate", "assessed_at": "…",
 "missing_total": 12, "eligible_total": 4,
 "by_classification": {"security": 4, "update": 8}, "by_severity": {"high": 4, "low": 8},
 "reboot_pending": false, "truncated": false,
 "updates": [{"id": "kb5032190", "name": "KB5032190", "title": "…", "classification": "security",
              "severity": "critical", "eligible": true, "vendor_severity": "Critical",
              "advisories": ["KB5032190", "CVE-2023-36033"], "reboot_required": true,
              "size_bytes": 716177408}]}
```

`updates` is capped at 200 entries (`truncated: true` beyond). An assessment
error emits `kind: "assessment_failed"` (severity low) with `error`.

Install: `kind: "install"`, `command_id` set, plus the `Result.output`
fields and `failed`, `requested`. Severity: highest severity among failed
updates, `info` if none failed.

## 6. `software` policy section

```json
"software": {
  "interval_minutes": 720,
  "allow": ["Google Chrome", "7-Zip*", "Microsoft Visual C++ * Redistributable*"],
  "allow_publishers": ["Microsoft Corporation", "Developer ID Application: Google LLC*"],
  "deny": ["AnyDesk*", "TeamViewer*"]
}
```

| Field | Default | Rules |
| --- | --- | --- |
| `interval_minutes` | 720 | Clamped to 60–10080, jittered ±20 %, budget-gated. |
| `allow` | `[]` | Product-name globs, case-insensitive, `*` only wildcard. |
| `allow_publishers` | `[]` | Publisher globs (Windows Publisher, rpm Vendor, macOS leaf signing identity). |
| `deny` | `[]` | Product-name globs; deny wins over allow. |

When `allow` and `allow_publishers` are both empty, nothing is
"unapproved" and only `deny` applies. On Linux every dpkg/rpm package is an
item, so an allow-list there must cover the base OS (e.g. publisher globs
for rpm vendors); deny-only is the practical default.

Events: `policy_drift`, `rule.rule_id` = `software.denied` (high) or
`software.unapproved` (medium); `raw = {kind: "software", change:
"added"|"present", verdict, name, version, publisher, source, scope?,
matched?}`; `file.file_path` = install path where known. `present` is
used on the first run and after a policy change, when everything installed
is evaluated. At most 50 per run, then one `software.summary` event with
`suppressed`.

## 7. Requested CONTRACTS.md changes

- Policy sections table: `patch` → link to §2; add `software` (owner patch
  lane) → §6.
- Modules table, `software`: "Installed-software inventory with allow/deny
  drift (`policy_drift`); install/uninstall pending catalogue entries".
- Event types table: `policy_drift` typical modules "posture, software".

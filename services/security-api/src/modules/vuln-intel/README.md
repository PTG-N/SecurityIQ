# vuln-intel: agent-based CVE matching (decision 14, batch V1)

Replaces Falcon Spotlight's agent-based vulnerability assessment. The agent's
`inventory` module sends the full software inventory (`inventory_snapshot`,
docs/agent/CONTRACTS.md); the server matches it against public
vulnerability data and keeps findings with evidence.

## Feeds

| Feed | Used for | Online source | Integrity |
| --- | --- | --- | --- |
| `osv` | Linux packages (Debian, Ubuntu, Red Hat, AlmaLinux, Rocky; any OSV ecosystem is stored) | `osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip` | MD5 from `x-goog-hash` |
| `nvd` | CVSS v3.x / v4.0 for every CVE; CPE ranges for third-party apps | `nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<year|modified>.json.gz` | SHA-256 from the `.meta` file |
| `msrc` | Windows build/UBR and KB matching (Security Update Guide CVRF) | `api.msrc.microsoft.com/cvrf/v3.0/cvrf/<yyyy-Mmm>` | none published; SHA-256 recorded |
| `kev` | known-exploited flag and due date | CISA KEV JSON | none published; SHA-256 recorded |
| `epss` | exploit probability (EPSS score and percentile) for explainable risk (decision 15) | FIRST EPSS daily CSV (`VULN_EPSS_URL`, default `epss.empiricalsecurity.com/epss_scores-current.csv.gz`) | none published; SHA-256 recorded |

Feed tables are global (no tenant column, no RLS). Every attempt is a
`vuln_feed_import` row: mode, source, each file with its SHA-256 and how it
was verified, records, status, error.

- **Scheduled:** hourly check; an online import runs when the last scheduled
  one is older than `VULN_FEED_INTERVAL_HOURS` (24). NVD loads the yearly
  files once, then the 8-day `modified` file.
- **Admin action:** `POST /api/v1/vulnerability/cve/feeds/import`.
- **Offline bundle (air-gapped):** a directory or `.zip` with `manifest.json`
  (`format: securityiq.vuln-bundle/v1`, every file with feed and SHA-256; a
  mismatch refuses the whole bundle). Put it in `VULN_FEED_BUNDLE_DIR` and
  import it from the console/API, or with the CLI. Build one on a connected
  machine with `cli.js build-bundle out.zip` (verifies the sources as above).

```bash
node dist/modules/vuln-intel/cli.js build-bundle feeds.zip          # connected machine
node dist/modules/vuln-intel/cli.js verify-bundle feeds.zip
DATABASE_URL=... node dist/modules/vuln-intel/cli.js import-bundle feeds.zip
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `VULN_FEED_ONLINE` | `true` | `false`: no downloads (air-gapped); bundles only |
| `VULN_FEED_INTERVAL_HOURS` | 24 | scheduled online import interval |
| `VULN_FEED_BUNDLE_DIR` | unset | folder of offline bundles the admin action may import |
| `VULN_FEED_BUNDLE_AUTO` | `false` | import every new bundle name in that folder on the hourly check |
| `VULN_OSV_ECOSYSTEMS` | `Debian,Ubuntu,Red Hat,AlmaLinux,Rocky Linux,Alpine` | OSV exports to download (Alpine for container images) |
| `VULN_EPSS_URL` | the FIRST daily file | where the EPSS CSV is downloaded from |
| `VULN_NVD_FIRST_YEAR` | 2002 | first NVD yearly file |
| `VULN_MSRC_MONTHS` | 24 | MSRC months on the first import |
| `VULN_FEED_STALE_HOURS_<FEED>` | osv/nvd/kev 48, msrc 840, epss 72 | when a feed is shown as stale |
| `VULN_MATCH_ENABLED` | `true` | the matcher loop (every 30 s) |

## Matching

| Platform | Inventory | Data | Confidence |
| --- | --- | --- | --- |
| Debian, Ubuntu | dpkg source package + source version | OSV, the release's own ecosystem (`Debian:12`, `Ubuntu:22.04:LTS`) | high (dpkg version rules) |
| RHEL, AlmaLinux, Rocky | rpm name / source RPM, `epoch:version-release` | OSV (`Red Hat:enterprise_linux:9::*`, `AlmaLinux:9`, ...) | high (rpmvercmp) |
| Windows OS | build + UBR, edition, architecture | MSRC FixedBuild per product | high |
| Microsoft products | KBs Windows Update reports missing (`patch_status`), not installed | MSRC KB per CVE | high |
| Windows / macOS apps | DisplayName + publisher, or bundle id | NVD CPE ranges via a curated alias table or exact product/vendor names | medium; versions that do not compare as dotted numbers never match |

Not matched (honestly absent): other Linux distributions, Windows without a
UBR, application CPEs without a version range, OS-level CPEs.

Severity: NVD CVSS v3.x, else NVD v4.0, else the advisory's CVSS vector,
else the vendor rating (Ubuntu priority, MSRC rating), else `unknown`.

A device is re-matched when its snapshot changes, a feed import succeeds, or
a newer `patch_status` arrives.

## Findings (`vuln_finding`, forced RLS)

One row per device x vulnerability (CVE, else advisory id) x component.
States: `open`; `fixed` only when a LATER inventory (or a later Windows
Update assessment for a missing KB) no longer matches, with that evidence in
`fixed_evidence` (removed, version changed, build changed, KB installed);
`accepted` by a person with a reason (optional `until`). A finding that
stops matching while the inventory is unchanged (feed data changed) keeps
its state and gets `unmatched_since`. A fixed finding that matches again is
reopened. An incomplete snapshot is never evidence of removal.

## API (additive, under `/api/v1/vulnerability/cve`)

| Route | Capability | Returns |
| --- | --- | --- |
| `GET summary` | risk:read | open by severity, KEV open, accepted, fixed in 30 days, devices affected, inventory coverage, feed states |
| `GET findings?state&severity&kev&device_id&component&confidence&match_source&q&limit&offset` | risk:read | `{ total, items }`, KEV and highest severity first |
| `GET top-software?limit` | risk:read | components with the most open findings |
| `GET devices/:deviceId` | risk:read | inventory snapshot facts, patch assessment, findings, each with `remediation` |
| `GET feeds` | risk:read | per feed: `state` (fresh, stale, missing, failing, running), age, last success, last attempt, error; bundles available |
| `POST feeds/import` `{feeds?}` or `{bundle}` | config:write | 202; starts an import (audited) |
| `POST findings/:id/accept` `{reason, until?}` | risk:prioritize | accepts an open finding (audited) |
| `POST findings/:id/reopen` | risk:prioritize | reopens an accepted finding (audited) |
| `POST rematch` | risk:prioritize | re-match every device of the tenant |

`remediation` is the existing GATED operation that would fix the finding:
`INSTALL_PATCHES` with ids the device's own assessment lists as missing, or
`INSTALL_SOFTWARE` with a signed catalogue package at or above the fix. The
console proposes it as a response action (second-person approval, the eight
gates, execute). It is never assumed to have worked.

# Scope lane `vulnmgmt`: vulnerability management endpoints (decision 15)

The 39 `vulnmgmt` rows of `endpoints.tsv`: 3 exist, 31 to build, 5 dropped
(Greenbone credentials and target resolution: there is no external scanner
to hold credentials or targets for).

Everything is served from SecurityIQ data:

- **agent CVE matching** (`vuln-intel`: `vuln_finding`, `vuln_device_inventory`,
  feed tables);
- **the in-house network scanner** (`network-scan`: `network_scan_job`,
  `network_scan_schedule`, `network_scan_host`, findings in `vulnerability`
  with `source_system = 'securityiq-netscan'`);
- **new here:** container-image inventories collected by the agent, an EPSS
  feed, finding dispositions and observations, a validation SLA.

New server code lives in `services/security-api/src/modules/vuln-mgmt/`
(one module, several controllers). One additive migration,
`1736090000000-VulnMgmt`.

## Findings

A finding key is either a `vuln_finding.id` (agent CVE match, uuid) or a
`vulnerability.finding_key` (scanner and container findings). Both stores
are read through one resolver; the response says which store
(`store: agent_cve | scanner`).

| Endpoint | Data | New |
| --- | --- | --- |
| `GET findings/:findingKey` | the row, device, risk (CVSS, EPSS, KEV, explainable score), current disposition, SLA state | — |
| `PATCH findings/:findingKey/disposition` | `{disposition: accepted_risk \| false_positive \| fixed \| open, reason, expires_at?}`, `risk:prioritize`, audited | `vuln_disposition` (insert-only history) |
| `GET findings/:findingKey/dispositions` | `vuln_disposition` rows, newest first | — |
| `GET findings/:findingKey/observations` | `vuln_observation` rows: each time a scan, inventory match or container scan saw, closed or reopened the finding | `vuln_observation`, filled by triggers on `vulnerability` and `vuln_finding` (every writer is covered without changing it) |
| `GET findings/scan-runs` | completeness of every run: network and web jobs (status, hosts tried and up, out-of-scope drops, window), container scans, agent inventory matches (complete snapshot, errors, matched against the current snapshot) | — |
| `GET findings/scan-runs/:id` | one run: `nsj-…`, `cis-…` or `inv:<deviceId>` | — |

How a disposition maps onto each store, without changing either store's
own rules:

| Disposition | Scanner store (`vulnerability.status`) | Agent CVE store (`vuln_finding.state`) |
| --- | --- | --- |
| `accepted_risk` | `accepted` | `accepted` (vuln-intel's own accept: reason, until) |
| `false_positive` | `false_positive` | `accepted`, reason prefixed `false positive:`; the matcher keeps it and re-opens it at expiry |
| `fixed` | `pending_validation`; a later completed scan resolves it, or reopens it if seen | stays `open`; the next inventory that no longer matches marks it `fixed` with evidence |
| `open` | `open` | `open` |

"Fixed" is a claim until a rescan or a newer inventory proves it; the
validation SLA measures how long that takes.

## Validation SLA

| Endpoint | Data | New |
| --- | --- | --- |
| `GET vulnerability/validation-sla` | hours per severity (default critical 72, high 168, medium 720, low 2160), plus every finding claimed fixed: due, validated, overdue, reopened | `vuln_validation_sla` (one row per tenant) |
| `PUT vulnerability/validation-sla` | `config:write`, audited | — |

## Schedules (over `network_scan_schedule`)

| Endpoint | Data |
| --- | --- |
| `GET scan-schedules`, `POST scan-schedules` | network-scan schedules; create needs `scan:execute` and an approval by another person (existing `network-scan/schedules/:id/approve`) |
| `GET scan-schedules/:id` | the schedule and its jobs (runs) |
| `PATCH scan-schedules/:id` | name and reason only keep the approval; any scan parameter sends it back to `pending_approval`, with the editor as requester (they cannot approve their own edit) |
| `DELETE scan-schedules/:id` | soft delete (`status = deleted`); unsent jobs of it are cancelled |
| `POST scan-schedules/:id/pause`, `/resume` | `paused` ↔ `active`; the approval is unchanged because the parameters are |
| `POST scan-schedules/:id/run` | one job now from an active schedule, carrying the schedule's approval |
| `GET endpoint-scan-schedules` | per endpoint: its scan target (or agent-reported address) and the active schedules whose targets cover it, with last and next run |
| `PATCH endpoint-management/endpoints/:deviceId/scan-target` | `endpoint.scan_target` (an IP address or a DNS name), `endpoint:write`, audited |

Migration: `network_scan_schedule.status` gains `paused` and `deleted`;
`profile` gains `web` (jobs too).

## Scans and feeds

| Endpoint | Data |
| --- | --- |
| `GET vulnerability/scans`, `POST vulnerability/scans` | scan requests are network-scan jobs (`requestKey` = job key). POST needs `scan:execute` and waits for approval |
| `POST vulnerability/scans/:requestKey/start` | the second person's approval (`response:approve`, never the requester); the scanner gets the job when its window opens |
| `POST vulnerability/scans/:requestKey/poll` | progress (status, acknowledged, hosts, findings so far, ingest summary) and expiry of a lapsed window; findings are ingested when the scanner uploads |
| `POST vulnerability/scans/:requestKey/cancel` | cancels a job not yet sent to the scanner |
| `GET vulnerability/scans/:requestKey` | report: job, hosts, findings |
| `POST vulnerability/scans/per-endpoint` | resolves each device to its scan target (`endpoint.scan_target`, else `endpoint.ip_address`) and requests one job for those addresses; unresolved devices are listed, not guessed |
| `GET vulnerability/software-cve` | vuln-intel feed status (OSV, NVD, MSRC, KEV and EPSS) with matching coverage |
| `POST vulnerability/software-cve/sync` | vuln-intel import (online or offline bundle), `config:write` |
| `GET endpoints/:deviceId/vulnerabilities` | the device's agent CVE findings, scanner findings on its address, container-image findings, with dispositions |

EPSS (new feed `epss` in vuln-intel): the FIRST EPSS daily CSV
(`VULN_EPSS_URL`, default the published `epss_scores-current.csv.gz`), into
global `vuln_epss` (cve, score, percentile, date). The score feeds the
explainable risk of both stores. Offline bundles may carry it too.

## Web scans

`POST vulnerability/web-scans` (plus `GET` for the list): a network-scan
job with the new profile `web`, `scan:execute`, two-person approval, the
same signed job, scope and rate limits. The `web` profile:

- probes only HTTP(S) ports (the scanner's HTTP and HTTPS port lists);
- runs the HTTP checks there: the existing security headers, default pages
  and exposed paths, plus new ones:
  - directory listing on `/`;
  - more exposed admin consoles, each recognised by a fixed marker:
    Jenkins, Grafana, Kibana, Jupyter, Webmin, Solr admin, the Spring Boot
    actuator heapdump, and the WordPress login;
  - an end-of-life server banner check (`http.outdated_server`) for
    versions below a fixed floor per product.

  The server banner's CPE goes through the existing CPE → CVE matcher
  (`netscan:cve` findings).

No exploits, no fuzzing, no credential guessing. Requests are GET only,
with no body sent and no credentials, and there is a fixed list of paths.

## Container images (new agent capability)

- **Agent:** new module `containers` (Linux), command
  `COLLECT_CONTAINER_IMAGES` (no approval: read-only, like `SCAN_PATH`;
  parameter `scanId`), event `container_inventory` (schema 2.9.0; proto CommandType 30). It reads,
  without running any tool and without talking to a daemon:
  - the Docker overlay2 image store
    (`/var/lib/docker/image/overlay2/{repositories.json,imagedb,layerdb}`,
    layers under `/var/lib/docker/overlay2/<cache-id>/diff`);
  - the containers-storage overlay store
    (`/var/lib/containers/storage/overlay-images/images.json`,
    `overlay-layers/layers.json`).

  For each image it finds the top-most layer holding `/etc/os-release`
  and the package database:
  - `var/lib/dpkg/status` (dpkg) and `lib/apk/db/installed` (apk) are
    parsed;
  - `var/lib/rpm` (sqlite or Berkeley DB) is reported as
    `package_db: rpm, packages_available: false` with the reason;
  - a containerd-only store is reported as not available.

  The module emits one or more parts per image and a final summary with the
  completion state.
- **Server:**
  - parts go to `container_image` (one row per device and image, the latest
    inventory);
  - matching uses vuln-intel's OSV data and comparators: dpkg through the
    host matcher; apk through a new `versions/apk.ts` comparator and the
    `Alpine:vX.Y` ecosystems (added to the default OSV ecosystems);
  - findings go into `vulnerability` with
    `source_system = 'securityiq-container'`;
  - a later complete inventory of the same image that no longer matches
    resolves them (validated); an image gone from the host resolves its
    findings too.
- **Endpoints:**
  - `GET vulnerability/container-images/images/:deviceId`;
  - `POST vulnerability/container-images/scans` (`scan:execute`, audited;
    issues the command);
  - `POST vulnerability/container-images/scans/:requestKey/cancel` (cancels
    a scan whose command is not yet delivered, and ignores late results);
  - `GET vulnerability/container-images/scans` and `/scans/:requestKey`
    (`cis-…`).

## Exists rows, verified

- `GET vulnerability`: reads `vuln_finding` (agent) and `vulnerability`.
  - Fixed: only SecurityIQ sources (`securityiq-%`) are shown; rows from
    removed tools are not.
  - Fixed: the agent rows carry their risk score.
- `GET vulnerability/summary`:
  - fixed: legacy rows excluded;
  - added: scan coverage (network hosts scanned in the last 7 days,
    container images inventoried, devices with an agent inventory).
- `POST vulnerability/score`: it scored only scanner rows. It now also
  scores agent CVE findings, with EPSS from `vuln_epss` and KEV. This uses
  new additive columns `epss_score`, `risk_score`, `risk_band` and
  `risk_reasons` on `vuln_finding`.

## Console

On the Vulnerability page, a new "Vulnerability operations" section with
these tabs:

- scan requests (request, approve or start, poll, cancel, per-endpoint);
- web scans;
- schedules (create, edit, pause, resume, run, delete);
- container images (scan a device, images, findings, cancel);
- scan runs;
- feeds (status, sync);
- validation SLA.

A finding detail page, `/vulnerability/findings/[findingKey]`, shows the
disposition form and history and the observations. The device page links
to the device's vulnerabilities.

## CI

- `deploy/local-pilot/ci/scope-vulnmgmt.mjs` calls every build and exists
  route.
- The container capability is proven with the real agent against a fixture
  image store. This uses the build tag `containersfixture` and
  `SECURITYIQ_CONTAINERS_FIXTURE`, as the device-control fixture does: a
  Debian 12 image carrying `siq-vuln-fixture 1.0-1`, matched by the CI
  bundle's synthetic advisory.

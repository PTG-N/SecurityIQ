# SOC lane design (decision 15)

Owner: `soc` lane. Rows: `lane=soc` in `endpoints.tsv` (71 rows: 49 build,
22 exists). Everything reads SecurityIQ data: agent events in
`security_event`, agent posture (`rule_result`, `detection`), agent CVE
findings (`vuln_finding`), agent-control tables (`device_agent`,
`agent_heartbeat`) and the new tables below. No adapter, proxy, external
tool or graph database.

Server code lives in `services/security-api/src/modules/soc/`. Console
pages live under `apps/security-web/src/app/soc/` (one nav entry, "SOC").

## The SOC pipeline (new, server)

A loop in `SocPipelineService` runs every 20 s per tenant, in a
tenant-bound transaction (forced RLS), with a cursor per tenant
(`soc_pipeline_cursor`, 2-minute overlap; every write is idempotent):

1. **Agent detections to alerts.** Each new `security_event` with
   `source = 'AGENT'` and `event_type = 'detection'` (telemetry and prevent
   findings) is upserted into `detection` (key `agent:<device>:<rule>`; a
   re-observation refreshes it) and raised as an alert through
   `AlertsService.raiseFromDetection`, with the event id kept in
   `alert.event_ids` (at most 200). Detections from the posture engine that
   have no alert are raised the same way. Before this, agent detection
   events never became alerts.
2. **Live IOC matching.** Each new agent event with a file hash
   (`file_hash`), remote address (`destination_ip`), domain
   (`metadata.agent.network.domain`) or URL is matched against active,
   unexpired indicators. A match is a `ti_match` row, a `detection`
   (`ioc:<device>:<indicator>`, rule `SIQ.IOC.<type>`) and an alert.
3. **Vulnerability alerting.** Open `vuln_finding` rows that meet the
   tenant's vulnerability alert policy raise one alert per device and
   vulnerability (`VULN:<device>:<vuln_id>`).
4. **Alert generation switch.** Every raise checks
   `soc_alert_generation` (scope `all`, or per `rule`). When generation is
   off, the would-be alert is recorded in `soc_alert_suppressed` instead.

## Endpoints

| Endpoint | Data source | New |
| --- | --- | --- |
| `POST alerts/:id/assign`, `POST alerts/assign` (≤ 500 ids), `GET alerts/assignees` | `alert.assigned_to`; assignees are `app_user` rows whose roles hold `case:write` | audit entries `alert.assigned` |
| `GET alerts/generation`, `POST alerts/generation/disable`, `POST alerts/generation/enable` | `soc_alert_generation` | reason 10–500 chars required; audited `alert.generation_disabled/enabled` |
| `GET alerts/generation/suppressed` | `soc_alert_suppressed` | |
| `GET alerts/groups`, `GET alerts/hosts`, `POST alerts/groups/acknowledge` | `alert` grouped by `source_rule_id` / `device_id`; acknowledge moves every `new` alert of the rule (optionally one device) to `acknowledged`, audited | |
| `GET alerts/insights` | `alert`: daily raised / acknowledged / resolved (14 days), open backlog, time to acknowledge (median, p90) per severity | |
| `GET alerts/triage` | open alerts ordered by SLA due time; SLA targets to acknowledge: critical 15 min, high 1 h, medium 4 h, low 24 h, info 72 h; `within`, `at_risk` (≥ 75% used), `breached` | |
| `POST alerts/reconcile` (exists) | now also raises alerts for agent detection events, IOC matches and the vulnerability policy, and honours the generation switch | |
| `GET/PUT alerts/vulnerability-policy` | `soc_vuln_alert_policy`: `enabled`, `min_severity`, `kev_always`, `min_cvss`; `vuln_finding` | audited |
| `GET/POST incidents`, `GET incidents/:key`, `POST incidents/:key/{alerts,alerts/remove,assign,notes,status,tags}`, `GET incidents/metrics` | `incident`, `incident_alert`, `incident_note`, `incident_event` (append-only trail: no UPDATE or DELETE grant) | statuses `new → investigating → contained → resolved → closed` (also `new/investigating → closed` as false positive, `resolved → investigating`); MTTA = acknowledged − first alert, MTTC = contained − first alert, MTTR = resolved − first alert |
| `GET integrations/threat-intel/feeds`, `/status`, `POST /sync` | `ti_feed`, `ti_feed_import` | see "Threat intelligence" |
| `GET integrations/threat-intel/reputation?value=` | `ti_indicator` + agent sightings in `security_event` (30 days) + `ti_match` | verdict `malicious`, `suspicious` or `unknown`; never "clean" |
| `GET integrations/threat-intel/hash-lookup?hash=` (neutral path for the old hash lookup) | hash indicators (manual and imported hash feeds), agent sightings, prevent detections with that hash | |
| `GET/POST integrations/threat-intel/campaigns`, `/:id`; same for `threat-actors` | `ti_campaign`, `ti_threat_actor` (also imported from STIX 2.1 bundles) | |
| `GET/PUT integrations/threat-intel/tlp-clearance` | `ti_tlp_clearance` (default `amber`) | indicator values above clearance are withheld in reads; matching still uses them |
| `GET endpoint-security/threat-intel` | indicators by type and source, matches (24 h / 7 d), last retro-hunts, loop lag | |
| `GET endpoint-security/threat-intel/indicators`, `/:id`; `POST .../indicators` (manual) and `POST .../indicators/:id/revoke` | `ti_indicator` with provenance, matches | manual indicators need `detection:tune` |
| `POST endpoint-security/ngav/ioc-retro-hunt` | `security_event.file_hash` over ≤ 90 days, for ≤ 1000 hashes or every active hash indicator | `ti_retro_hunt`, matches with `mode = 'retro'` |
| `GET graph/detections/:detectionKey/story` | detection, its device, process chain, events ±30 min, IOC matches, alerts, incidents, users logged on, response actions | nodes and edges |
| `GET graph/endpoints/:deviceId/blast-radius` (exists, was a graph-database query) | Postgres relationships, breadth-first, ≤ 5 hops | moved to the soc module; the old route is removed from `graph.controller.ts` |
| `GET graph/paths` | same relationships; `from` (+ `to`) shortest path, or attack paths from compromised devices to `to`, or impact paths from `from` | |
| `GET security/overview`, `GET security/endpoints/:deviceId`, `GET security/feature-map`, `GET security/workflows` | every table above, plus `agent_heartbeat` module health | feature map is a fixed catalogue whose status is computed from live data |

### Relationships for attack paths (Postgres only)

Edges are read with one bounded SQL query over the last 30 days:

| Edge | From | Evidence |
| --- | --- | --- |
| `logged_on` | user → device | `logon` events with `raw_event.outcome` not `failure` |
| `remote_logon` | device → device | `logon` with a `source_ip` owned by another device |
| `connected_to` | device → device | `network_connect` whose `destination_ip` is owned by another device |
| `detected_on` | detection → device | `detection` |
| `matched_on` | indicator → device | `ti_match` |

A device owns an IP when its own `network_connect`/`network_listen`
events carry that `source_ip` in the last 7 days. Paths are found by
breadth-first search in the API over at most 20,000 edges; the response
says when the cap was hit. Reach is "observed" because every edge is an
observed logon or connection, with its time and an event id.

## Threat intelligence

- **Indicator store** `ti_indicator`: `sha256`, `sha1`, `md5`, `domain`,
  `ipv4`, `ipv6`, `url`; normalised value; confidence 0–100; severity; TLP
  (`clear`, `green`, `amber`, `amber+strict`, `red`); source (`manual` or a
  feed id); provenance (feed, file, file SHA-256, import id, bundle key id,
  actor); `valid_until` (expiry, default 90 days for feed rows); active.
- **Feeds** are data files, never a tool or platform API:
  - `csv` (`type,value[,confidence,tlp,severity,description,valid_until]`),
  - `plain` (one value per line, type declared by the feed),
  - `stix2` (a STIX 2.1 bundle: `indicator` objects with simple
    equality patterns on `file:hashes`, `domain-name`, `ipv4-addr`,
    `ipv6-addr`, `url`; `campaign`, `threat-actor`/`intrusion-set` and
    `attributed-to`/`indicates` relationships).
  - **Online, scheduled:** `TI_FEEDS` (JSON list: `id`, `name`, `url`
    (https only), `format`, `type`, `confidence`, `tlp`,
    `interval_hours` ≥ 1, `max_mb` ≤ 64). Checked hourly; off unless
    configured. `TI_FEED_ONLINE=false` switches downloads off.
  - **Signed offline bundles:** `manifest.json`
    (`format: securityiq.ti-bundle/v1`, files with feed, format and
    SHA-256) plus `manifest.sig` (Ed25519 over the manifest bytes). The key
    must be a trusted publisher key: `TI_BUNDLE_PUBLIC_KEYS` (server) or a
    tenant key added with `config:write` (audited). No trusted key means
    the bundle is refused (fail closed); one bad file refuses the bundle.
    Bundles come from `TI_FEED_BUNDLE_DIR` (sync by name) or in the sync
    request body (≤ 180 KB decoded, inside the API's 256 KB JSON limit).
  - Re-import of a feed expires that feed's indicators that are no longer
    listed (`full` files).
- **Agent-side matching:** built by the `ti` lane (`docs/agent/THREAT-INTEL.md`):
  a signed indicator set (`ARTIFACT_KIND_INDICATOR_SET`) is pushed to every
  agent; prevent blocks hashes, webfilter domains, firewall addresses. The
  `ti` lane also added built-in feeds, CIDR indicators, the allow list,
  false-positive marks (both honoured by the matching above) and scores.

## RBAC (existing capabilities only)

| Action | Capability |
| --- | --- |
| Read alerts, groups, insights, triage, incidents, threat intel, graphs, overview | `behavior:read` (incidents also `case:read`; graphs `graph:query`; threat-intel feeds/status `integration:read`) |
| Assign, acknowledge, reconcile, incidents writes | `case:write` |
| Alert generation on/off, vulnerability alert policy | `detection:tune` |
| Manual indicators, campaigns, actors, retro-hunt | `detection:tune` (retro-hunt: `behavior:read` + `case:write`) |
| Feed sync, trusted bundle keys, TLP clearance | `config:write` (TLP clearance: `policy:approve` or `config:write`) |

## Tables (one additive migration, forced RLS)

`soc_pipeline_cursor`, `soc_alert_generation`, `soc_alert_suppressed`,
`soc_vuln_alert_policy`, `incident`, `incident_alert`, `incident_note`,
`incident_event`, `ti_feed`, `ti_feed_import`, `ti_bundle_key`,
`ti_indicator`, `ti_campaign`, `ti_threat_actor`, `ti_tlp_clearance`,
`ti_match`, `ti_retro_hunt`.

## Verified `exists` rows

Alerts list/detail/events/status/summary and reconcile, detections list,
status, attack matrix and rule catalogue, rules list/shadow metrics/
transition/bundle, hunt and its pivot and facets, correlation by device
and multi-source, risk assess/cases/detail/acknowledge, and blast radius
are checked for agent data. Fixes: alerts now come from agent detections
(pipeline); hunt and risk read agent CVE findings (`vuln_finding`) instead
of the old scanner table; the rule list includes the agent baseline
bundle's rules with their agent `rule_result` counts; blast radius reads
Postgres.

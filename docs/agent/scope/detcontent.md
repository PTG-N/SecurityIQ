# Detcontent lane: design (decision 17, gap 4)

The full design is `docs/agent/DETECTION-CONTENT.md`. This file lists the
lane's endpoints and their data sources, as SCOPE-COMMON asks.

`endpoints.tsv` has no rows for this lane; the routes are new, under
`/api/v1/detection-content`. The existing `/api/v1/rules` (posture rules,
soc lane) and `/api/v1/detections/rules` are unchanged; `RulesService`
only refuses its own transitions for `edr_behaviour` rules.

| Endpoint | Data source |
| --- | --- |
| `GET status` | library load result, engine cursor (`detection_content_cursor`), last published rule set, devices holding it (`agent_heartbeat.artifacts_held`) |
| `GET rules`, `GET rules/:id` | library (`content/detections`) + `detection_rule` (domain `edr_behaviour`) + `detection_content_hit` (7 d) + dispositions + exceptions |
| `GET rules/:id/shadow-metrics` | `detection_content_hit` (lifecycle shadow) + `detection_content_disposition` |
| `POST rules/:id/lifecycle`, `POST lifecycle/bulk` | `detection_rule.status`, `detection_content_lifecycle_request`, audit |
| `GET lifecycle/requests`, `POST …/approve`, `POST …/reject` | `detection_content_lifecycle_request`, two persons |
| `GET/POST exceptions`, `POST exceptions/:id/revoke` | `detection_content_exception`, audit |
| `GET coverage` | library ATT&CK mapping × tenant lifecycle × test status |
| `GET fp-review` | `detection_content_disposition` joined with alerts/hits, per ISO week |
| `GET alerts`, `POST alerts/:alertId/disposition` | `alert` (source rule `SIQ-*`), `metadata.detection_content`, dispositions |
| `GET devices`, `PUT devices/:deviceId/criticality` | `device_agent` + `endpoint.business_criticality` (row created from the agent record when missing), audit |
| `GET ruleset`, `POST ruleset/publish` | `detection_content_ruleset`, artefact releases (`ARTIFACT_KIND_DETECTION_RULES`) |
| `GET/POST simulations` | `detection_content_simulation`; the server computes fired rules from `detection_content_hit` |

New agent capability: module `detect` (Sigma-style rule evaluation on the
device, `internal/detrules`) and the pushed artefact kind
`ARTIFACT_KIND_DETECTION_RULES` (proto 11). No new event type or command.

CI proof: `deploy/local-pilot/ci/scope-detcontent.mjs` (every route and its
shape, RBAC, the Linux simulation subset end to end with the real agent,
alert within 120 s). Windows: the attack-simulation job on the GitHub
Windows runner.

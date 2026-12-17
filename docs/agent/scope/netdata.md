# Scope lane `netdata`: perimeter (Zscaler side) and data protection

Decision 15. Rows with `lane=netdata` in `endpoints.tsv` (39). Every
endpoint reads SecurityIQ data only: agent events in `security_event`,
agent-control tables (access, firewall, policies, heartbeats) and the new
tables below. No proxy, resolver, IDS or DLP product sits behind any of them.

## Where the code goes

| Part | Path |
| --- | --- |
| Server module (all `integrations/*` routes) | `services/security-api/src/modules/perimeter/` |
| Migration | `services/security-api/src/migrations/1736096000000-PerimeterDlp.ts` and `1736095000000-AgentDlpCommands.ts` |
| Agent: network threat detection | `agent/securityiq-agent/internal/modules/netdetect/` (module `netdetect`) |
| Agent: endpoint DLP | `agent/securityiq-agent/internal/modules/dlp/` (module `dlp`) |
| Console | `apps/security-web/src/app/perimeter/`, `apps/security-web/src/app/data-protection/` |
| CI | `deploy/local-pilot/ci/scope-netdata.mjs` (route check) and `deploy/local-pilot/ci/netdata-e2e.mjs` (real agent) |

## Contract changes (each its own commit)

1. Event type `dlp_match` (schema 2.10.0; 2.8.0 and 2.9.0 are rassist's and vulnmgmt's): requires
   `file.file_path`; `raw_event` carries `channel` (`removable` |
   `watched_folder`), `detectors` (id → count), `total_matches`,
   `file_size`, `bytes_scanned`, `truncated`, `extractor` (`text` |
   `ooxml`), `action` (`audit` | `blocked` | `block_failed`),
   `quarantine_id` (blocked only), `policy_sha256`. Never content, never a
   matched value or a snippet.
2. Commands `APPLY_DLP_POLICY` (32, `policySha256`) and `REMOVE_DLP_POLICY`
   (30) owned by `dlp` (rassist holds 27, 28; detect holds 29, itops 30, vulnmgmt 31). Policy alone only audits; the
   removable-media block is armed only by `APPLY_DLP_POLICY` for the exact
   section hash (the device-control pattern, rule 7). Issued only by the DLP
   enforcement rollout (two-person for more than one device).
3. Policy sections `netdetect` and `dlp`, unknown keys refused.

Network detections need no new event type: `detection` with module
`netdetect` and `rule.rule_id` `netdetect.<detector>`.

## Endpoints

### Private access

| Endpoint | Data source |
| --- | --- |
| `GET integrations/policies` | `access_app`, `access_rule`, `access_gateway` (state as the Access page computes it), device posture from the same query the gateway document uses (healthy agent, critical posture failures, isolation, state age), the webfilter rules and the firewall policy summary. One unified view, read only |

### Web gateway

On the device the web gateway is the `webfilter` SNI check plus the
`access` proxy; at the edge it is `accessgw`. No TLS interception, so a
URL rule is enforced on its host only; a URL with a path is refused with
that reason instead of over-blocking.

| Endpoint | Data source / behaviour |
| --- | --- |
| `GET/POST web-gateway/rules`, `PATCH/DELETE web-gateway/rules/:id` | New table `perimeter_rule` (`surface = 'web'`): `domain`, `url` (host only) or `category`, `allow`/`block`, enabled. Audited |
| `POST web-gateway/publish` (extra) | Compiles enabled web and DNS rules into the group's `webfilter` section (`block_domains`, `allow_domains`, `blocked_categories`; these three lists are replaced, so the rule tables are their only source), keeps every other key, publishes the next policy version |
| `POST web-gateway/acl-check` | Decision for `{host, port, device_id?, user?}`: web rules first (allow wins over block, as on the agent), then the access app catalogue and rules evaluated as the gateway does (priority, groups, users, `require` against the device state). Answers `allow`/`deny` with the reason and rule. The gateway itself still decides locally from its signed document (fail closed when the control plane is unreachable); this route answers the same question on demand for operators and for a gateway device (agent-authenticated twin `POST web-gateway/gateway/acl-check`) |
| `POST web-gateway/ingest/access-log` | Agent-authenticated, registered gateway devices only. Takes access-log records in the `access_connection` shape and stores them through the agent event pipeline (same validation). An operator token gets 401 |
| `GET web-gateway/events` | `access_connection` events decided by a gateway plus `web_block` events with method `sni`/`connect` |
| `GET web-gateway/status` | Rule counts, gateways (online/offline), webfilter and access module health across devices, 24h blocked counts |

### DNS security

| Endpoint | Data source / behaviour |
| --- | --- |
| `GET/POST dns-security/rules`, `PATCH/DELETE dns-security/rules/:id` | `perimeter_rule` (`surface = 'dns'`): `domain` or `category` |
| `POST dns-security/publish` (extra) | Same compiler as the web gateway (one list on the device serves both) |
| `GET dns-security/events` | `web_block` with method `dns`, and `dns_query` events from `webfilter` |
| `POST dns-security/ingest/query-log` | Not needed: query logs arrive as `dns_query` events from the agent's own resolver. Answers `not_applicable` with that reason and the 24h count received |
| `GET dns-security/rpz-zone` | The effective block list as an RPZ zone (`text/dns`): `CNAME .` for block, `CNAME rpz-passthru.` for allow, `name` and `*.name`. Category rules are listed as comments: the agent enforces them from the signed category list, the zone does not expand them |
| `GET dns-security/status` | Rule counts, devices with webfilter healthy, DNS filter applied (last `APPLY_DNS_FILTER` result), 24h blocks |

### Network security

| Endpoint | Data source / behaviour |
| --- | --- |
| `GET/POST network-security/rules`, `PATCH/DELETE network-security/rules/:id` | New table `perimeter_fw_rule`: ordered host-firewall rules with the `firewall` section's own syntax and limits (validated with the host-firewall validator) |
| `GET network-security/ruleset-preview` | The `firewall` section the rules compose (`mode`, `default_inbound` from query), its text, SHA-256, the validator summary, and whether it differs from the saved `network-security` firewall policy |
| `POST network-security/apply` | Saves the composed section as firewall policy `network-security` and requests a host-firewall rollout for the device group; more than one device waits for a second person on the existing Host Firewall approval flow |
| `GET network-security/events` | `detection` events from `netdetect` (see below) |
| `POST network-security/ingest/suricata-alerts` | Not needed: detections are made on the endpoint and arrive as events. Answers `not_applicable` with the reason |
| `GET network-security/status` | Rule counts, firewall device sync states, netdetect health across devices, 24h detections and firewall blocks |

**netdetect (new agent module).** Observes `network_connect` and
`dns_query` from telemetry and webfilter (no packet capture, no driver).
Typed detectors, all bounded (at most 4096 tracked keys, cooldown per key):

| Detector | Rule | Signal |
| --- | --- | --- |
| `port_scan` | `netdetect.port_scan` (T1046) | one remote host contacted on ≥ N distinct ports, or ≥ M distinct hosts on one port, within a window; also inbound from one source |
| `beaconing` | `netdetect.beaconing` (T1071) | ≥ K connections to one destination at regular intervals (jitter below a policy percentage) |
| `indicator` | `netdetect.indicator_ip` / `netdetect.indicator_domain` (T1071) | destination IP/CIDR or queried name on the policy's indicator lists |
| `unusual_port` | `netdetect.unusual_port` (T1571) | outbound to a policy-listed port |

This is endpoint-side behaviour detection over connection metadata. It is
**not** a network IDS appliance: no packet payloads, no protocol decoding,
no signatures, nothing seen that the device itself does not open or answer.

### Perimeter summary

`GET perimeter/summary`: last 24 h from `security_event`, per source:
webfilter (`web_block`; inspected = logged `dns_query` events, `null` with
the reason when the policy logs only blocked queries), access
(`access_connection` allowed/blocked), firewall (`firewall_block` blocked
and audit-mode would-be blocks), network detections (`netdetect`).

### Data loss prevention

| Endpoint | Data source / behaviour |
| --- | --- |
| `GET/POST dlp/rules`, `PATCH/DELETE dlp/rules/:id` | New table `dlp_detector`: `builtin` (`card_number` with Luhn, `aadhaar` with Verhoeff, `pan_india`, `iban` with mod-97, `email`, `secret_key`), `keywords` (≤ 256, ≤ 128 chars each) or `regex` (RE2 syntax, ≤ 512 chars, no backreferences or lookaround, repetition ≤ 1000), `min_matches`, severity |
| `GET/POST dlp/settings` (extra) | Table `dlp_settings`: watched folders, extensions, size limit, removable media on/off and `audit`/`block` |
| `POST dlp/publish` (extra) | Composes and publishes the `dlp` section for a device group |
| `POST dlp/enforcement` (+ `:id/approve`, `:id/reject`) (extra) | `APPLY_DLP_POLICY` / `REMOVE_DLP_POLICY` rollout; more than one device needs a second person |
| `POST dlp/test` | Runs the configured (or a given) detector set on sample text (≤ 64 KiB) with the same rules as the agent; answers counts per detector and match offsets in the sample only |
| `GET dlp/events` | `dlp_match` events |
| `GET dlp/status` | Detector counts, settings, devices with `dlp` healthy / enforcing, 24h matches and blocks, coverage statement |

**dlp (new agent module).** Inspects, in user mode:

- files copied to removable media: mount points come from `devicecontrol`
  `device_connect` events (`mass_storage` with `mount_point`); new or
  changed files under them are scanned;
- files in policy-listed watched folders (polled by modification time,
  plus `file_create`/`file_modify` events when telemetry watches them).

Limits: file size cap (default 10 MiB, at most 50 MiB), at most 120 files a
minute, walk depth and count caps, `Budget().Allow()` before every file.
Plain text and OOXML (`docx`, `xlsx`, `pptx`, bounded decompression) are
read; other formats are skipped and counted. Audit by default. With
`removable_media.action: block` **and** an `APPLY_DLP_POLICY` for that
exact section, a matching file on removable media is moved into the
agent's quarantine (`module.LocalQuarantine`, restorable with
`RESTORE_FILE`), after the copy: there is no pre-write block in user mode.

**Not covered:** browser uploads, email, cloud and SaaS apps, printing,
clipboard, network shares, encrypted or image-only files (no OCR), PDF.

### Data security (exists, verify and extend)

| Endpoint | Finding |
| --- | --- |
| `GET data-security/movement`, `decisions`, `summary` | Fed by the agent's posture snapshots (`network_connections` table) through `AgentPostureService` → `evaluateMovement`; the v1 ingest path is off by default (decision 12). Verified. `summary` gains DLP counts; `movement` gains removable-media copies with sensitive data |
| `GET data-security/assets` | Read `data_asset`, which nothing writes: always empty. Now answers DLP-discovered assets (folders and removable media where `dlp_match` found sensitive data, with detector counts) and still lists `data_asset` rows if any |
| `GET data-security/policy-rules` | Static catalogue of the deterministic policy engine (SecurityIQ's own). Verified; DLP detectors are listed under `dlp/rules` |

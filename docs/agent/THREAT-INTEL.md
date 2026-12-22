# Threat intelligence (lane `ti`)

Status: design for the `ti` lane, 18 Dec 2026. Builds on the soc lane's
indicator store (`docs/agent/scope/soc.md`, "Threat intelligence"). This
document is written before the code and is updated with it.

Threat intelligence in SecurityIQ is **data only**: public threat-data
files, signed offline bundles and analysts' own indicators. No external
tool, platform API or third-party agent is used. Matching happens in two
places:

1. **Server** (soc pipeline, 60–80 s after the event): every agent event
   with a file hash, remote IP, DNS name or URL is checked against active
   indicators. This is detection.
2. **Device** (new): a signed indicator set is pushed to every agent.
   `prevent` blocks matching files, `webfilter` blocks indicator domains and
   `firewall` reports (audit) or blocks (managed rules) indicator IPs. This
   is prevention.

Allow lists and false-positive marks apply to both places.

## 1. Feeds

### 1.1 Built-in feeds

Each built-in feed is a fixed definition in
`services/security-api/src/modules/threat-intel/catalogue.ts`: URL, parser,
indicator type, schedule, confidence, TLP, expiry, row and size caps,
licence, and whether it is on by default. A tenant can switch a feed off
or on, and change its confidence (audited); URLs and parsers are not
editable (no generic fetching).

Licences were checked on 18 Dec 2026 against the publishers' pages. The
abuse.ch terms of use (effective 4 Nov 2025, updated 21 Oct 2026) say
MalwareBazaar, URLhaus and ThreatFox **may need a paid subscription for
commercial or for-profit use**, while Feodo Tracker, SSL Blacklist and
YARAify are **free without limits under CC0** for commercial and
non-commercial use. Quest Global's internal use is commercial, so only the
CC0 abuse.ch feeds are on by default.

| Feed id | Publisher / data | Type | Default | Interval | Confidence | Expiry | Licence / terms |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `abusech-feodo` | abuse.ch Feodo Tracker, recommended botnet C2 IP blocklist (`ipblocklist_recommended.json`) | ipv4 | **on** | 1 h | 90 | 7 d | CC0 per abuse.ch terms of use; free for commercial use |
| `abusech-sslbl-ip` | abuse.ch SSL Blacklist, botnet C2 IP list (`sslipblacklist.csv`) | ipv4 | **on** | 1 h | 85 | 7 d | CC0 per abuse.ch terms of use; free for commercial use |
| `spamhaus-drop-v4` | Spamhaus DROP v4 (`drop_v4.json`, hijacked netblocks) | cidr | **on** | 24 h | 95 | 3 d | Free "regardless of size or business type"; credit The Spamhaus Project and keep the date and copyright with the data; fetch at most once per hour (we fetch daily) |
| `spamhaus-drop-v6` | Spamhaus DROPv6 (`drop_v6.json`) | cidr | **on** | 24 h | 95 | 3 d | as above |
| `digitalside-ips` | DigitalSide Threat-Intel OSINT (`lists/latestips.txt`) | ipv4 | **on** | 12 h | 60 | 7 d | MIT licence (repository `davidonzo/Threat-Intel`); 7-day retention upstream |
| `digitalside-domains` | DigitalSide Threat-Intel OSINT (`lists/latestdomains.txt`) | domain | **on** | 12 h | 60 | 7 d | MIT licence |
| `digitalside-urls` | DigitalSide Threat-Intel OSINT (`lists/latesturls.txt`) | url | **on** | 12 h | 60 | 7 d | MIT licence |
| `abusech-malwarebazaar` | abuse.ch MalwareBazaar recent SHA-256 export | sha256 | off | 1 h | 90 | 90 d | **Commercial use may need a paid subscription** (abuse.ch terms); needs an abuse.ch Auth-Key (`TI_ABUSECH_AUTH_KEY`). Switching it on requires an acknowledgement that the licence is held |
| `abusech-urlhaus` | abuse.ch URLhaus recent URLs (`csv_recent`) | url + domain | off | 1 h | 80 | 30 d | as MalwareBazaar |
| `abusech-threatfox` | abuse.ch ThreatFox recent IOCs (`export/csv/recent`) | sha256, md5, sha1, domain, ipv4, url | off | 1 h | from the row (0–100) | 30 d | as MalwareBazaar |

Not built in: OpenPhish community feed (its terms limit it to
non-commercial use), PhishTank (registration and its own terms), the
"aggressive" abuse.ch lists (the publisher warns they cause false
positives). Any of these can still be brought in as a signed bundle by
someone who holds the right.

**CISA KEV** is context, not an indicator feed: it lists exploited CVEs,
not hashes, domains or addresses. vuln-intel already imports it daily
(`vuln_kev`). The Threat Intelligence overview shows the KEV catalogue's
date and size and the number of open KEV findings on agent devices, read
from vuln-intel; nothing is duplicated.

There is no built-in free hash feed that allows commercial use. Hash
indicators come from manual entries, STIX/CSV files, signed bundles, and
MalwareBazaar or ThreatFox once the owner holds the subscription. The
console says so on the feeds page.

### 1.2 Per-feed pipeline

For each feed, on its schedule (the hourly loop checks which feeds are due):

1. **Fetch** over https through the server's outbound path (Node `fetch`,
   which honours the deployment's `HTTPS_PROXY`). Redirects must stay https.
   The body is streamed and cut at the feed's byte cap.
   `TI_FEED_ONLINE=false` switches every download off (air-gapped).
2. **Parse** with the feed's own parser (`parsers.ts`): strict, bounded, a
   row that does not validate is counted as rejected with a reason (first
   20 kept), never guessed.
3. **Normalise** with the store's rules (`indicators.ts`): lowercase hex,
   canonical IPs and CIDR blocks, lowercase domains without the trailing
   dot, URLs without fragments; defanged forms (`hxxp`, `[.]`) undone.
4. **De-duplicate** within the file (last row wins) and across imports (the
   store's unique key `(tenant, type, value, source)`); the same value from
   two feeds is two rows, so provenance and scoring see both.
5. **Confidence mapping**: the feed's confidence, or the row's own where the
   format has one (ThreatFox `confidence_level`). A tenant override replaces
   the feed default.
6. **TLP**: `clear` for every built-in public feed.
7. **Expiry and ageing**: each row gets `valid_until = now + feed expiry`
   at every listing. A feed that stops listing a value expires it at the
   next full import. Ageing lowers the score (2.3) between listings.
8. **Row cap**: at most `max_rows` rows per import (per feed, default
   200,000); the rest are counted as `capped` in the import record.
9. **Health**: `fresh`, `stale` (no success for 2 intervals), `failing`
   (last attempt failed), `missing` (never succeeded), `disabled`; last
   success, last error, rows added/updated/expired/rejected/capped, active
   indicators, next due time.

### 1.3 CIDR indicators

Spamhaus DROP lists netblocks. A new indicator type `cidr` holds IPv4 and
IPv6 blocks in canonical form (host bits zero). IPv4 blocks wider than /8
and IPv6 wider than /16 are refused (they would cover too much). Server
matching uses `inet <<= cidr`. The device set carries them as prefixes.

### 1.4 Signed offline bundles (air-gapped servers)

Same pattern as vuln-intel's `cli.js build-bundle`:

```bash
# on a connected machine (needs the Ed25519 private key, PKCS#8 PEM)
node dist/modules/threat-intel/cli.js build-bundle out-dir --key ti-publisher.pem
node dist/modules/threat-intel/cli.js verify-bundle out-dir --public-key <base64>
# on the air-gapped server: copy out-dir into TI_FEED_BUNDLE_DIR, then
# POST /api/v1/integrations/threat-intel/feeds/sync {"bundle": "<name>"}
```

`build-bundle` downloads every enabled built-in feed (or `--feeds a,b`),
writes each file unchanged, and a `manifest.json`
(`securityiq.ti-bundle/v1`) whose entries name the feed and use format
`builtin` (the importing server applies that feed's own parser), with each
file's SHA-256; `manifest.sig` is the Ed25519 signature over the manifest
bytes. The importing server verifies it with a trusted publisher key, as the
soc lane built (fail closed: no trusted key, a bad signature or one bad file
refuses the whole bundle).

## 2. Curation

### 2.1 Allow lists

`ti_allow`: known-good `sha256`, `sha1`, `md5`, `domain` (covers its
subdomains), `ipv4`, `ipv6`, `cidr`; a reason (10–500 characters), who
added it and an optional expiry. An allow entry:

- removes matching indicators from the device set (and is pushed as an
  explicit allow so a stale indicator on the device cannot block it),
- stops server-side matching for that value (no `ti_match`, no alert),
- makes the reputation lookup say `allow_listed`.

At most 10,000 active entries per tenant. Every add and remove is audited
(`threat_intel.allow_added`, `threat_intel.allow_removed`).

### 2.2 False positives

`POST indicators/:id/false-positive` (reason required) marks an indicator
false positive: it stops matching on the server, leaves the next device set,
and is excluded from reputation verdicts. Optional `allow: true` also adds
the value to the allow list, so the same value from another feed is
suppressed too. A match (`ti_match`) can be marked false positive; that marks
its indicator. Undo with `POST indicators/:id/false-positive/clear`. Audited.

### 2.3 Score

Every indicator has a score 0–100, recomputed at import, at each match and
by the hourly ageing pass:

```
score = clamp(0, 100,
          confidence × source_weight × age_factor + sighting_bonus)
source_weight: manual 1.0; feed weight from the catalogue (0.6–1.0); bundles 0.9
age_factor:    1.0 for 7 days after the source last listed it, then linear
               down to 0.5 at valid_until
sighting_bonus: +5 per distinct device that sighted it in 30 days, at most +15
```

Device layers compare their minimum confidence with the score.

### 2.4 Bulk expire and revoke

`POST indicators/bulk` with an action (`expire` or `revoke`), a reason and a
typed filter (`source`, `type`, `ids` ≤ 5,000, `max_score`,
`older_than_days`). It changes at most 100,000 rows per call and records the
count in the audit entry. No free-text query.

### 2.5 Audit

Every change goes to the tenant's hash-chained audit log: feed settings,
imports (who or schedule), indicators added, updated, revoked, expired in
bulk, false-positive marks and clears, allow-list changes, protection
settings, device-set publishes.

## 3. On-device protection

### 3.1 The indicator set artefact (contract change)

A new pushed artefact kind **`ARTIFACT_KIND_INDICATOR_SET`** (proto 10, or
the next free number on `feature/endpoint-agent` when this lane merges),
format `securityiq.indicator-set/v1`.
It goes through the existing release registry and signed-artefact channel:
the control plane signs `securityiq-artifact-v1` bytes that include the kind,
so a signature for any other kind never verifies (the signing domain), the
agent installs it under the SR-07 rollback rule and modules read it through
`module.VerifiedArtefacts`, which re-verifies the command-key signature on
every call. The heartbeat's `update_status` / `artifacts_held` report the
version each device holds.

Text, one entry per line (streamable, no JSON parse of a large document):

```
securityiq.indicator-set/v1
{"version":"1.1766050000000","issued_at":"2026-12-18T10:00:00Z","layers":{"hash":{"mode":"block","min_confidence":90},"domain":{"mode":"audit","min_confidence":70},"ip":{"mode":"audit","min_confidence":70}},"counts":{...}}
sha256 <64 hex> <score>
sha1 <40 hex> <score>
md5 <32 hex> <score>
domain <name> <score>
ip <address or CIDR> <score>
allow-sha256 <64 hex>
allow-sha1 <40 hex>
allow-md5 <32 hex>
allow-domain <name>
allow-ip <address or CIDR>
```

Rules the agent enforces (`internal/tiset`, fail closed: one bad line
refuses the set and the previous set stays):

- first line exactly the format; second line the header JSON (unknown keys
  refused); `counts` must equal the lines read;
- modes `off`, `audit`, `block`; `min_confidence` 0–100;
- caps: 500,000 SHA-256, 100,000 SHA-1, 100,000 MD5, 200,000 domains,
  100,000 IPs/CIDRs (IPv4 ≥ /8, IPv6 ≥ /16), 10,000 allow entries per type;
  the artefact at most 48 MiB;
- memory: hashes in sorted fixed-size arrays (32/20/16 bytes + 1 score
  byte each, binary search), domains in a sorted string slice, addresses in
  sorted `netip.Addr` slices and a short prefix list. One parsed copy per
  version is shared by every module. At the caps that is under 40 MB; with
  the server's default caps (200,000 hashes, 100,000 domains, 50,000 IPs)
  under 15 MB.

Updates are **full versions**: the release channel installs whole files
and keeps the rollback rule. The server publishes a new version only when
the content changed, at most every `TI_PUBLISH_MIN_MINUTES` (15), or at
once from the console. Modules re-read the artefact every 5 minutes and on
a policy change, and keep the parsed set until the version changes.

### 3.2 Layers and defaults

The layer switches travel in the signed set header, so they are the same
for every device of the tenant and change with the next publish
(`GET/PUT threat-intel/protection`, `config:write`, audited). No policy
section of another lane changes.

| Layer | Module | Default mode | Default minimum | What block does | What audit does |
| --- | --- | --- | --- | --- | --- |
| hash | `prevent` | **block** | 90 | A file whose SHA-256 (or SHA-1/MD5, 4) matches is a `malicious` finding (`SIQ.ThreatIntel.Hash`, severity critical) and is quarantined through the decision-10 path with all its safety rules | Finding reported with severity high, `raw_event.threat_intel.mode: audit`; never quarantined |
| domain | `webfilter` | **audit** | 70 | The resolver answers with the block address (`web_block`, reason `threat_intel`) | The name resolves normally; `web_block` with `response_status: detected`, reason `threat_intel` |
| ip | `firewall` | **audit** | 70 | Managed block rules, only through `APPLY_FIREWALL_POLICY` | Each connection to an indicator address is reported (`firewall_block`, rule `ti-indicator`, `response_status: detected`); nothing changes on the device |

Hash block follows decision 10's safeguards: same quarantine path as
`QUARANTINE_FILE` (protected paths, the agent's own files and links
refused), the file is hashed again just before the move and respond checks
it once more, allow-listed hashes and paths, canaries and archive members
are never quarantined, the `auto_quarantine.max_per_hour` cap is shared,
every quarantine is a `response_action` with `automatic: true`, and
`RESTORE_FILE` restores it. The switch is `hash.mode` in the protection
settings, per tenant (decision 10's "policy controls it").

Domain block needs `webfilter` enabled with upstreams (its own policy);
otherwise the domain layer is inactive and the module health says so.
Allow lists in the set and the webfilter policy's `allow_domains` both win
over indicators.

IP block: the indicator addresses become a rule group `ti-indicators`
(outbound and inbound block, at most 8,192 addresses, 256 per rule, placed
after the core permits and before the policy's rules). They are added only
when `APPLY_FIREWALL_POLICY` applies the section, so the device changes
only through that verified command; the applied record keeps the addresses
so the start-up re-apply is the same rule set. A newer set waits for the
next apply (health: `indicator set <v> pending apply`). The control plane
is never blocked: an indicator address or block that covers a
control-plane endpoint is dropped from the group and counted, and the
module's own control-plane check still runs on the whole rule set.
Isolation still wins (respond's isolation table is evaluated before the
managed firewall, `HOST-FIREWALL.md` 6). In a firewall policy whose `mode`
is `audit`, the group is audit too.

### 3.3 Status per device

`GET threat-intel/protection/devices`: for every enrolled device, the set
version it reports holding (`update_status` / `artifacts_held`), whether
that is the latest published, the update state (`applied`, `failed` with
the reason), and the three modules' health details (`indicators:<version>`
in prevent, webfilter and firewall health).

## 4. More hash types

Decision: **the agent does not compute MD5 or SHA-1 for executed files.**
`prevent` already computes SHA-1 and MD5 in the same read as SHA-256, and
only while a loaded set holds entries of that type (`HashSet.needSHA1`,
`needMD5`). Indicator-set entries of those types feed the same switch, so
the cost exists only when such indicators are pushed, and only for files
prevent scans (on-access, scheduled, on demand). Telemetry's
`process_start` keeps SHA-256 only: adding two more digests to every
process start would raise hashing cost by about 60% for a small share of
indicators (every feed we use publishes SHA-256). The values are already in
`scan_result` and `detection` `raw_event` (`sha1`, `md5`), so **no event
schema change** is needed.

## 5. Console

A new top-level area **Threat Intelligence** (`/threat-intel`, capability
`behavior:read`):

- **Overview**: indicators by type and source, feed health, matches and
  blocks (24 h / 7 d), device protection coverage, KEV context.
- **Feeds**: each feed with licence, schedule, health, last import, counts,
  enable switch (licence acknowledgement for gated feeds), sync now, bundle
  import.
- **Indicators**: search (value, type, source, score, state), detail with
  provenance, score breakdown, sightings, matches, blocks; false positive,
  revoke; manual add; bulk expire/revoke.
- **Allow list**: add, remove, expiry.
- **Protection**: layer switches, published versions, publish now, per
  device version and module status.
- **Matches and blocks**: server matches and device blocks/audits.
- **Campaigns and actors**: existing endpoints.

The existing `/soc/threat-intel` page stays and links here.

## 6. API (new routes; existing soc routes unchanged)

Base `/api/v1/integrations/threat-intel` (`integration:read` to read feeds;
`behavior:read` for the rest; writes as listed):

| Route | Capability |
| --- | --- |
| `GET feeds/catalogue` | `integration:read` |
| `PUT feeds/:id/settings` (enabled, confidence, licence_ack) | `config:write` |
| `GET feeds/:id/imports` | `integration:read` |
| `GET indicators/search`, `GET indicators/:id/detail` | `behavior:read` |
| `POST indicators/:id/false-positive`, `/false-positive/clear`, `POST matches/:id/false-positive` | `detection:tune` |
| `POST indicators/bulk` | `detection:tune` |
| `GET/POST allow-list`, `POST allow-list/:id/remove` | `behavior:read` / `detection:tune` |
| `GET/PUT protection` | `behavior:read` / `config:write` |
| `POST protection/publish`, `GET protection/versions`, `GET protection/devices` | `config:write` / `behavior:read` |
| `GET matches` (server matches + device blocks) | `behavior:read` |
| `GET overview` | `behavior:read` |

Existing routes (`feeds`, `status`, `sync`, `reputation`, `hash-lookup`,
`campaigns`, `threat-actors`, `tlp-clearance`, `endpoint-security/threat-intel/*`,
retro-hunt) keep their shapes; `feeds` and `status` also list the built-in
feeds and report device-side protection instead of "not built".

## 7. Data (one additive migration, forced RLS)

- `ti_indicator`: new columns `score`, `false_positive`, `fp_reason`,
  `fp_by`, `fp_at`, `listed_at`, `sighting_devices`; type `cidr` allowed.
- `ti_feed_setting` (tenant, feed, enabled, confidence, licence_ack_by/at).
- `ti_feed_import`: new columns `capped`.
- `ti_allow` (allow list).
- `ti_protection` (layer settings per tenant).
- `ti_device_set` (published set versions, counts, sha256, size, who).
- `agent_artifact_release` kind CHECK widened with
  `ARTIFACT_KIND_INDICATOR_SET`.

## 8. Limits and honest gaps

- This development environment cannot reach the feed hosts; CI proves
  parsers and imports with fixture files written in each publisher's
  documented format (`fixtures/`), never live downloads. First live fetch
  happens on a deployed server.
- No built-in hash feed that is free for commercial use (1.1).
- Domain blocking needs webfilter (it is off by default in code).
- IP blocking changes the device only through `APPLY_FIREWALL_POLICY`; a
  new set waits for the next apply.
- Full versions only, no deltas.
- Layer settings are per tenant, not per device group.
- Windows and macOS: the code paths are the same files (platform-neutral);
  only Linux runs in the local pilot.

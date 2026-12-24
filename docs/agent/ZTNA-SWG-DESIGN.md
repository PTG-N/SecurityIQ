# Zero-trust private access and web filtering: design (batch Z)

Lane: ztna · Status: design for the MVP on `lane/ztna` · Decision 14 items 2
and 3 · 14 Dec 2026

This replaces two Zscaler products on Quest Global's internal, managed
devices:

- **ZPA** (private access): the SecurityIQ **access gateway**
  (`cmd/accessgw`) and the agent **`access`** module.
- **ZIA** (secure web access): the agent **`webfilter`** module.

Everything runs in **user mode**. There is no network driver, TUN or Wintun
adapter, WFP callout, kext, network extension or eBPF program (CLAUDE.md
rule 5), no TLS interception (decision 14 item 3), and the Go code uses the
standard library only.

## 1. What this does NOT do compared with Zscaler

Read this first. These are real gaps, not roadmap promises.

| Zscaler has | SecurityIQ batch Z | Consequence |
| --- | --- | --- |
| A global network of points of presence (PoPs) | Gateways we deploy ourselves, inside our own networks | No anycast, no "nearest PoP"; latency is whatever the path to our gateway is. We operate, patch, scale and monitor gateways ourselves |
| A cloud broker in the middle (ZPA): neither user nor app connector has inbound ports | **Direct device → gateway** connections on the corporate network or VPN; **without VPN** (decision 17 item 6): our own internet-facing access broker and outbound-only app connectors (`ZTA-BROKER.md`) | Direct mode: the gateway listens on one TCP port inside the network. Broker mode: no inbound port into internal networks; we run the broker zone ourselves |
| Cloud TLS inspection, DLP, sandboxing, file-type control (ZIA) | **None.** DNS answers and the TLS SNI / CONNECT host name only | Anything decided by URL path, content or file is invisible. A site on an allowed domain that serves malware is allowed |
| CASB (SaaS tenant control, shadow-IT discovery by API) | **None** | No "allow only our Microsoft 365 tenant", no SaaS posture |
| Protection for unmanaged devices (browser access, PAC in the cloud) | **Managed devices with the SecurityIQ agent only** | A personal phone or contractor laptop gets nothing; it also cannot reach private apps (correct, but it means no clientless access) |
| Full-tunnel traffic capture: every TCP/UDP flow of every process | **Apps that honour the proxy (PAC, SOCKS) or use the per-app loopback forwards** for private access; **DNS** for web filtering | A process that ignores proxy settings and DNS (hard-coded IPs, its own DoH) bypasses web filtering, and reaches private apps only if the network lets it (it should not: private apps should only accept the gateway) |
| UDP private apps, ICMP, server-initiated flows | **TCP only** | No private-app UDP (e.g. some VoIP, SNMP), no ping through the tunnel |
| IdP-authenticated user per connection (SAML/OIDC re-auth, step-up) | **Lane idp:** an access ticket from an IdP sign-in **with MFA** in the user's browser (loopback flow), bound to the device certificate, sent on every tunnel stream and checked by the gateway against IdP rules (`IDENTITY.md` section 8). Rules without IdP fields still use the signed-in users the agent reports | One ticket per device (multi-user hosts share it); no per-app step-up |
| Browser isolation, bandwidth control, ZDX | None (ZDX is batch D) | — |
| Mature URL category database (billions of URLs, ML classification) | A **signed category list we publish** (`ARTIFACT_KIND_WEB_CATEGORIES`), domain-level | Categories are only as good as the list we source and maintain. No real-time classification of new domains |

What we **gain**: no third-party cloud sees our internal traffic or DNS;
policy, posture and isolation come from the same control plane and the same
command key the agent already trusts; every decision is logged as a
`security_event` next to the rest of the endpoint telemetry.

## 2. Architecture

```
 managed device (agent)                         internal network
 ┌───────────────────────────────────┐          ┌──────────────────────────────┐
 │ app (browser, ssh, psql…)         │          │  accessgw (app connector)     │
 │   │ PAC / SOCKS5 / CONNECT /      │  mTLS    │   ├ verifies device cert      │
 │   │ loopback forward              │  HTTP/2  │   ├ decides per connection    │
 │   ▼                               │ ───────► │   │  (signed access policy)   │
 │ access module (127.0.0.1 only) ───┼──────────┼─► └ dials host:port ─► app    │
 │                                   │          │                              │
 │ webfilter module                  │          │   outbound mTLS              │
 │   DNS 127.0.0.1:53 ──► upstreams  │          │        │                     │
 │   CONNECT/SNI 127.0.0.1:3129      │          └────────┼─────────────────────┘
 └───────────┬───────────────────────┘                   │
             │ session long poll (existing)              ▼
             ▼                                  ┌──────────────────────────────┐
   control plane (agent-control) ◄──────────────┤ access-gateway/session        │
   apps, gateways, rules, device states,        │ (signed access policy doc)    │
   category releases, events                    └──────────────────────────────┘
```

Three trust anchors, all existing:

1. **Device CA** (per tenant, KMS/HSM): issues every agent's client
   certificate at enrolment. The gateway verifies device certificates
   against it, and additionally requires the exact certificate fingerprint
   the control plane lists as current for that device (so a revoked or
   superseded certificate is refused within one policy refresh).
2. **Command key** (per tenant, KMS/HSM): signs device policy (which carries
   the agent's app routing table and the gateway's TLS certificate) and the
   **access policy document** each gateway receives (apps, rules, device
   states). Neither the agent nor the gateway accepts unsigned routing or
   decisions.
3. **Pinned control-plane CA**: the agent and the gateway talk to the control
   plane only through it (unchanged, SR-05).

## 3. The access gateway (`cmd/accessgw`)

### 3.1 Registration and control-plane channel

The gateway **enrols exactly like an agent**: same Ed25519 identity, same
CSR, same device CA, same request signatures, same pinned CA, same command
key learned at enrolment. That reuses audited code (`internal/agent`,
`internal/controlplane`, `internal/identity`, `internal/sigkey`) instead of a
second authentication scheme.

1. An administrator creates the gateway in the console (Access → Gateways):
   name, the address devices connect to, the TLS names. The server returns a
   **one-time registration code** (stored as a SHA-256 hash, 24 h) and a
   **single-use enrolment token** for device group `access-gateways`.
2. `accessgw register` enrols with the token (`POST enrol`), generates its
   own TLS server key (ECDSA P-256) and a self-signed certificate for the
   given names, and calls `POST access-gateway/register` (mTLS + request
   signature) with the gateway id, the registration code and the
   certificate. The server binds the gateway record to the enrolled
   device id and burns the code.
3. `accessgw serve` polls `POST access-gateway/session` every 10 s (outbound
   only) with counters, and receives the **signed access policy document**.
   It uploads its own `access_connection` events through `POST events`
   (device id = the gateway's own id; the client device is in `raw_event`).

The gateway's device record lives in group `access-gateways`; it has no
agent modules and no session poll, so the device list shows it as a
platform-`linux` device without heartbeats. The Access → Gateways page is
the place to see its health (last poll, policy version, counters).

### 3.2 The signed access policy document

```
POST access-gateway/session  {gateway_id, version, policy_version, stats}
→ {document: base64, signature: base64, version, issued_at, expires_at, poll_after_seconds}
```

Signed bytes (command key, Ed25519 or ES256 r||s, same ring as everything
else), each field `<decimal byte length>:<bytes>\n`:

1. `securityiq-access-policy-v1`
2. `gateway_id`
3. `version` (decimal, increases with every issued document)
4. `issued_at` (Unix seconds)
5. `expires_at` (Unix seconds)
6. lowercase hex SHA-256 of the document bytes

The document (`format: "securityiq.access-policy/v1"`) repeats
`gateway_id`, `version`, `issued_at` and `expires_at` (must equal the signed
values) and carries:

- `apps`: `{id, name, hosts[], ports[], gateways[]}`. Hosts are exact
  names, `*.suffix` wildcards, IP addresses or CIDR blocks; ports are
  numbers or `a-b` ranges.
- `rules`: `{id, app_id, priority, action: allow|deny, device_groups[],
  users[], require: {max_state_age_seconds, healthy_agent, posture_pass}}`.
- `devices`: one row per active device of the tenant: `{device_id, group,
  users[], cert_sha256[], isolated, state_at, agent_healthy,
  posture_critical_failures, posture_at}`.

`expires_at` is `issued_at` + 15 minutes. A gateway whose document has
expired refuses **every** connection (`policy_stale`) until it gets a new
one: fail closed. A gateway never accepts a document with a lower version
than the one it holds (rollback), nor one for another gateway id.

**Format v2 (lane idp, `IDENTITY.md` section 8):** when an enabled rule
names IdP users or groups, requires a signed-in user or MFA, or sets
`require.max_posture_age_seconds`, the document is
`securityiq.access-policy/v2`: rules carry `idp_users`, `idp_groups` and
the new `require` keys, and each device row lists its live access tickets
(`user_tickets: [{sha256, user, subject, groups, mfa, cert_sha256,
expires_at}]`). A gateway that knows only v1 refuses v2 (fail closed).
Without such rules the document stays v1.

**Trade-off against ZPA:** ZPA's app connectors keep serving with cached
policy through a broker outage. We choose 15 minutes because the document
is also the gateway's only view of isolation and posture; a longer cache
means an isolated device keeps access longer if the control plane is down.

### 3.3 Decision, per connection

The gateway decides **every new connection** (every tunnel stream), and
re-decides **every open connection** when a new document arrives, closing
those that are now denied. In order, the first match wins:

| Check | Deny reason |
| --- | --- |
| Document missing or expired | `policy_stale` |
| Device not in `devices`, or certificate fingerprint not listed for it | `unknown_device` |
| App id unknown, target host:port not inside the app's hosts and ports | `not_an_app` |
| App bound to other gateways | `wrong_gateway` |
| Device isolated (always, not configurable) | `device_isolated` |
| First rule for the app whose device group and user match: action deny | `rule_deny` |
| …allow, but device state older than `max_state_age_seconds` (default 300) | `posture_stale` |
| …allow, `healthy_agent` and the agent reported a failed module or no heartbeat | `agent_unhealthy` |
| …allow, `posture_pass` and the latest posture has failing critical controls | `posture_failed` |
| …allow, `require.mfa` and the access ticket has no MFA (v2) | `mfa_required` |
| No rule matched, but an IdP rule needed a sign-in (v2) | `user_signin_required` |
| No rule matched; a ticket came but its user matched no IdP rule (v2) | `user_not_permitted` |
| No rule matched | `no_matching_rule` (default deny) |

IdP rules (v2) are evaluated as `IDENTITY.md` 8.4 describes: an allow rule
whose IdP user is unknown is skipped, a deny rule for named IdP users
applies when no live ticket came.

`device state` comes from the control plane: the last heartbeat (isolation
report, module health), the latest posture report (critical failing rules)
and the logged-in users of the latest posture snapshot. The device cannot
assert any of it to the gateway, so a compromised device cannot claim to be
compliant. Freshness: the heartbeat arrives at least every ~30 s, the
gateway refreshes every 10 s, so an isolation takes effect at the gateway
within about a minute even without the agent's local check (section 4.4).

Hostnames are resolved **by the gateway**, with its own resolver. When an
app is defined by CIDR, the resolved address must be inside it; when by
name, the name must match. The gateway never dials a target outside the
app's definition, so the tunnel is not an open proxy into the network.

### 3.4 Device tunnels: HTTP/2 as the multiplexer

Each device keeps **one TLS 1.3 connection per gateway** with ALPN `h2`
and carries every application connection as one **HTTP/2 stream** (RFC
9113) on it. We chose HTTP/2 from the Go standard library over a custom
frame format:

- It is a reviewed, fuzzed multiplexer with per-stream and per-connection
  flow control, stream reset, GOAWAY and PING, all in `net/http`.
- The framing is a public standard; a packet capture with the session keys
  decodes in Wireshark.
- A custom format (yamux-like) would need its own flow control, which is
  where such protocols usually break.

The framing, per application connection:

```
:method POST   :path /v1/tunnel   :authority <gateway name>
x-siq-app:     <app id>
x-siq-target:  <host>:<port>        (host as the user typed it: name or IP literal)
x-siq-user:    <local user, optional, informational>
x-siq-access-ticket: <the IdP user's access ticket, optional (IDENTITY.md 8)>
DATA frames →  client bytes (END_STREAM = client half-close)

← :status 200                       connection open; DATA frames carry server bytes
← :status 403  x-siq-deny: <reason> denied; no target connection was made
← :status 502  x-siq-error: dial    target unreachable
← :status 503  x-siq-deny: policy_stale
```

A reset stream (RST_STREAM) in either direction aborts that connection
only. The gateway closes a stream with RST_STREAM(CANCEL) when a policy
refresh denies it.

The device side uses `http.Transport` with a dialer provided by the agent
runtime (`module.GatewayDialer`, section 6): the module never sees the
device private key; the runtime dials TLS 1.3 with the device client
certificate and verifies the gateway.

**Gateway server certificate.** The gateway generates a self-signed
certificate at registration and the control plane records it. The agent's
`access` policy section carries it (inside the command-key-signed device
policy), and the agent trusts **exactly that certificate** for that gateway
(it is the only root in the pool, and the server name must match). No
`InsecureSkipVerify`, no public CA, and replacing a gateway certificate
needs a signed policy change.

### 3.5 Relay (phase 2: the ZPA model, no inbound ports)

**Superseded (decision 17 item 6):** built as the access broker and app
connectors in `ZTA-BROKER.md`, with the decision at the internet-facing
broker (SME ZTA-01/02) instead of a blind relay; section 3.4 there says why.
The original sketch, for the record:

- `accessgw` opens an **outbound** mTLS connection to a relay service on the
  control plane's edge (`relay.<cp>:443`) and keeps it open (HTTP/2,
  extended CONNECT or a long-lived POST). The relay authenticates it as a
  registered gateway (device certificate + gateway binding).
- The device connects outbound to the relay too, presenting its device
  certificate, and asks for gateway `G`. The relay checks only that the
  device is enrolled and active (coarse), then **splices** the device's
  stream onto a new stream of gateway `G`'s outbound connection.
- Inside that spliced stream the device and the gateway run the **same**
  TLS 1.3 + HTTP/2 tunnel as in direct mode, end to end. The relay sees
  ciphertext only, and all fine-grained decisions stay at the gateway.
- So phase 2 adds one service and one dial path in the agent
  (`gateways[].relay`); the gateway, the tunnel protocol and the decision
  engine do not change.

Cost: relay bandwidth runs through our control-plane edge; it needs to be
scaled and placed regionally (this is the part where Zscaler's PoP network
is the real product).

## 4. The agent `access` module

### 4.1 Local listeners (127.0.0.1 only)

| Listener | Default | Purpose |
| --- | --- | --- |
| HTTP proxy | `127.0.0.1:3128` | `CONNECT host:port` for TLS and any TCP; absolute-URI `GET http://…` for plain HTTP; `GET /proxy.pac` serves the PAC file |
| SOCKS5 | `127.0.0.1:1080` | RFC 1928 CONNECT, no authentication, domain names passed through unresolved (`socks5h`) |
| Per-app forwards | none | `{listen: "127.0.0.1:15432", target: "db.corp.example:5432"}`: a plain TCP listener for clients that cannot use a proxy |

Only loopback addresses are accepted for `listen` (the policy is refused
otherwise), so the device never becomes a proxy for its LAN. Other local
users on a multi-user host can use the listeners; the gateway attributes
the connection to the device, and to its logged-in users (section 1).

A connection to a target that matches **no app** is refused locally
(`not_an_app`): the access proxy is not a general proxy. When the PAC sends
everything else DIRECT (the default), the proxy only ever sees app traffic.

### 4.2 Routing apps to the proxy: PAC, not DNS

We serve a **PAC file** from the agent (`http://127.0.0.1:3128/proxy.pac`)
and configure the system proxy auto-config URL through MDM or GPO (Intune
"Proxy settings", Windows GPO `AutoConfigURL`, macOS configuration profile
`com.apple.proxy.http.global`/`ProxyAutoConfigURLString`). The PAC returns
`PROXY 127.0.0.1:3128` for app hosts (`dnsDomainIs`, `shExpMatch`,
`isInNet` for CIDR apps) and `pac_default` for everything else (`DIRECT`, or
the web filter's SNI proxy).

Why not a local DNS answer that points app names to loopback forwards:

- DNS answers carry no port. A loopback forward per (host, port) means one
  loopback address per app host, which needs aliases on macOS
  (`ifconfig lo0 alias`, a device change) and collides when two apps share
  a name with different ports.
- Many internal names resolve publicly or to split-horizon answers; lying
  in DNS breaks the VPN and on-premises cases where the device can reach
  the app directly. PAC is evaluated per URL and the browser still resolves
  through the gateway (`PROXY`), so split DNS stays correct.
- PAC is what Zscaler Client Connector itself relies on for browser
  traffic in many deployments, and every browser and most HTTP stacks
  honour it.

The cost: non-proxy-aware clients (ssh, database drivers, RDP clients) need
per-app forwards or SOCKS configuration (`ssh -o ProxyCommand='nc -X 5 -x
127.0.0.1:1080 %h %p'`). ZPA captures them transparently with its driver;
we cannot without one (rule 5).

### 4.3 Policy section `access`

The full key table is in `CONTRACTS.md`. Summary: `enabled`, `http_listen`,
`socks_listen`, `pac_default`, `gateways[]` (`id`, `address`,
`server_name`, `certificate_pem`), `apps[]` (`id`, `name`, `hosts`, `ports`,
`gateways`), `forwards[]` (`listen`, `app`, `target`), `connect_timeout`,
`idle_timeout`. The control plane generates the `gateways` and `apps`
parts from the catalogue (Access → Policy → "Publish to group").

The agent's copy of the apps is a **routing table**, not an authorisation:
the gateway decides. An agent with a forged routing table gains nothing.

### 4.4 Local checks and isolation

Before opening a tunnel the module checks, locally:

- the target belongs to an app (`not_an_app`);
- **the device is not isolated**: the runtime's `module.IsolationView`
  reports respond's isolation record; isolated means `device_isolated`.

The second check matters because isolation's agent permit lets the agent's
own process reach `allow_hosts`; if a gateway is in `allow_hosts`, the
local proxy would otherwise be a way around isolation. The gateway denies
isolated devices too (section 3.3), so this is defence in depth.

### 4.5 Events

`access_connection` (new, essential): one event per connection on the
device (`module: access`) and one at the gateway (`module: accessgw`,
`raw_event.decided_by: "gateway"`). `response_status` is `allowed` or
`blocked`; `network` carries the target; `raw_event` carries `app_id`,
`gateway_id`, `decision`, `reason`, `rule_id`, `bytes_up`, `bytes_down`,
`duration_ms`, `client_device_id` (gateway events). The gateway's event is
the authoritative record: a device can suppress its own events, not the
gateway's. Severity: `info` allowed, `low` denied, `medium` for
`device_isolated` and `unknown_device`.

## 5. The agent `webfilter` module

### 5.1 Local DNS resolver

A UDP and TCP DNS server on `listen` (default `127.0.0.1:53`), forwarding to
the policy's `upstreams` (required: the module never guesses, because once
the OS points at us the system resolvers are us). The message parser is
ours (stdlib has none exported); it reads the header, the question and the
answer records, and refuses compressed-pointer loops and over-long names.

For each query, in order:

1. **Allow list** (`allow_domains`, suffix match on label boundaries): wins
   over everything; forwarded.
2. **Block list** (`block_domains`), then **categories**
   (`blocked_categories` looked up in the signed category artefact): answer
   `A block_ipv4` / `AAAA block_ipv6` (default `0.0.0.0` / `::`, or the
   address of an internal block page), other types NODATA; emit
   `web_block`.
3. **Safe search** (`safe_search: true`): queries for the big search
   engines are answered with a `CNAME` to the vendor's enforcement name and
   the addresses the upstream gives for it:

   | Names | CNAME target |
   | --- | --- |
   | `www.google.<tld>`, `google.<tld>` | `forcesafesearch.google.com` |
   | `www.bing.com`, `bing.com` | `strict.bing.com` |
   | `www.youtube.com`, `m.youtube.com`, `youtubei.googleapis.com`, `youtube.googleapis.com`, `www.youtube-nocookie.com` | `restrict.youtube.com` |
   | `duckduckgo.com`, `www.duckduckgo.com` | `safe.duckduckgo.com` |

4. Otherwise forward. Each upstream is tried in order with a 2 s timeout
   (`upstream_timeout`); if every upstream fails the client gets
   `SERVFAIL` and the module is `degraded` until an answer succeeds. A
   truncated UDP answer is passed back as is (the client retries over TCP,
   which we forward over TCP).
5. **CNAME cloaking:** a forwarded answer whose CNAME chain reaches a
   blocked name is replaced by the block answer.

`dns_query` events (optional type, shed first) are emitted for `blocked`
queries by default (`log_queries`: `none`, `blocked`, `all`). `web_block`
(new, essential) is emitted once per (domain, reason) per minute, with
`raw_event.method` `dns` or `sni`, `reason` (`block_list`, `category`,
`cname`), `category`, `qtype`.

### 5.2 Pointing the operating system at it

Rule 7: the agent changes system DNS **only inside a command handler**.
Two new commands, owned by `webfilter`, no approval needed (like
`SCAN_PATH`; they change only DNS client configuration and are reversible):
`APPLY_DNS_FILTER` and `REMOVE_DNS_FILTER`.

| OS | `APPLY_DNS_FILTER` | `REMOVE_DNS_FILTER` |
| --- | --- | --- |
| Windows | An **NRPT** rule (Name Resolution Policy Table) under `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig\SecurityIQ-WebFilter`: namespace `.`, `GenericDNSServers` = the listen address, `ConfigOptions` 8. The DNS Client applies NRPT to every name regardless of the adapters' DNS servers, so a DHCP change does not undo it, and adapters are not touched. | Deletes that key |
| Linux | `/etc/systemd/resolved.conf.d/90-securityiq-webfilter.conf` with `DNS=<listen>` and `Domains=~.`, then `systemctl try-reload-or-restart systemd-resolved` (fixed arguments) | Deletes the file and reloads |
| macOS | `networksetup -setdnsservers <service> 127.0.0.1` for every enabled network service, after saving each service's previous servers in the module StateDir | Restores the saved servers |

Organisations that prefer MDM can push the same settings instead (Intune
NRPT via the `DnsClient` CSP or a GPO; macOS DNS settings payload
`com.apple.dnsSettings.managed`), and never run the commands. On Linux
without systemd-resolved, `APPLY_DNS_FILTER` answers `failed` (we do not
rewrite `/etc/resolv.conf`, which DHCP clients own).

Limits we accept: on Linux, a link with its own DNS servers and
`DefaultRoute=yes` can still be asked in parallel by resolved for some
queries; macOS `networksetup` settings can be changed back by an admin
user; on Windows, NRPT does not cover applications that bring their own DNS
(browser DoH). The PAC + SNI path (5.3) covers proxy-aware HTTPS in those
cases. Browsers' own DoH should be turned off by MDM (Chrome
`DnsOverHttpsMode=off`, Edge, Firefox `network.trr.mode=5`); we document it,
we cannot enforce it without a driver.

### 5.3 SNI check (optional), no TLS interception

With `sni.enabled`, `webfilter` runs an HTTP proxy on `sni.listen`
(default `127.0.0.1:3129`) and the `access` PAC sends non-app traffic there
(`pac_default: "PROXY 127.0.0.1:3129; DIRECT"` when the policy wants
fail-open, without `DIRECT` for fail-closed). For `CONNECT host:443` the
module checks the CONNECT host, then **peeks** the TLS ClientHello and
checks its SNI, then dials directly and copies bytes. It never terminates
TLS. A blocked name gets `403` (CONNECT) or the connection is closed after
the ClientHello (SNI), and a `web_block` with `method: sni`. Encrypted
ClientHello (ECH) hides the real SNI; the CONNECT host still applies.

We put the SNI proxy in `webfilter` and only the PAC in `access`, so each
module owns one concern; "the same local proxy" for the user is the one PAC
URL the system is configured with.

### 5.4 Category data

A new signed artefact kind, **`ARTIFACT_KIND_WEB_CATEGORIES`** (proto value
9), through the existing release pipeline (admin `POST
artifacts/ARTIFACT_KIND_WEB_CATEGORIES/<version>`, monotonic versions,
command-key signature over the artefact signing bytes, re-verified on every
read by `module.VerifiedArtefacts`). Body (JSON, ≤ 50 MB):

```json
{"format": "securityiq.web-categories/v1", "version": "2026.12.14.1",
 "categories": {"gambling": ["bet.example", "casino.example"], "malware": ["..."]}}
```

The module polls every 5 minutes, keeps the previous list when a new one
fails to verify or parse, and reports the version in its health detail.
Sourcing the list (a commercial feed, UT1/Toulouse lists, abuse.ch, our own
SOC) is an operational decision outside this batch.

### 5.5 During isolation

`webfilter` keeps running while the device is isolated: blocked names are
still answered locally. Isolation allows DNS to the host's resolvers for
root / SYSTEM (respond `isolation.allow_dns`), so forwarding works when the
upstreams are those resolvers; otherwise allowed names get `SERVFAIL`.
`access` refuses every connection locally and every gateway refuses the
device, so only the control plane stays reachable, as before.

## 6. Contract changes (core-style, this batch)

Proposal: `docs/agent/proposals/ztna-contracts.md`. Each lands in one
commit with its proto change, docs and tests:

1. Event types `access_connection` and `web_block` (schema 2.3.0, after the vuln lane's 2.2.0; server
   `wire/events.ts`).
2. `ARTIFACT_KIND_WEB_CATEGORIES = 9`, readable through
   `module.VerifiedArtefacts`; server artefact kinds and release table.
3. Commands `APPLY_DNS_FILTER`, `REMOVE_DNS_FILTER` (proto enum, Go and
   server catalogues, `agent_command` type CHECK widened by a new
   migration).
4. Runtime capabilities `module.GatewayDialer` (TLS 1.3 + h2 to a gateway
   with the device certificate, trusting only the given certificate) and
   `module.IsolationView` (the registry's merged isolation report).
5. Signing domain `securityiq-access-policy-v1` (server signer allow-list,
   agent verifier in `internal/accesspolicy`).

## 7. Per-OS status of the MVP

| Piece | Windows | Linux | macOS |
| --- | --- | --- | --- |
| `access` listeners, PAC, forwards, tunnels | yes (portable Go) | yes | yes |
| `webfilter` resolver, categories, safe search, SNI proxy | yes (portable Go) | yes | yes |
| `APPLY_DNS_FILTER` / `REMOVE_DNS_FILTER` | NRPT registry rule (not run on a VM) | systemd-resolved drop-in (unit-tested against a temporary root; not on a VM) | `networksetup` (parser unit-tested; not on a Mac) |
| System proxy (PAC URL) | MDM / GPO | per desktop environment; MDM-style tools | MDM profile |
| `accessgw` | builds; not supported as a service yet | yes (container in the local pilot) | builds |

## 8. Needs the architect

Nothing in this MVP needs a driver or TLS interception. These would, and
are **not** built:

- **Transparent capture** of non-proxy-aware TCP and UDP for private apps:
  Wintun/WFP redirect (Windows), a TUN device or eBPF (Linux), a Network
  Extension (macOS). Needs written approval under rule 5.
- **TLS inspection** for URL-path filtering and DLP: a device-trusted root CA
  and interception; needs a separate approval under decision 14 item 3.
- **Blocking DoH and hard-coded-IP bypass** reliably: needs a WFP or
  Network Extension filter.

## 9. Testing

- Go: `internal/accesspolicy` (signing bytes golden vector, decision table),
  `access` (SOCKS5, CONNECT, PAC, forwards, local deny, isolation),
  `cmd/accessgw` integration (agent proxy → gateway → HTTP and raw TCP test
  servers: allow, rule deny, posture deny, stale posture, isolation deny,
  unknown certificate, live revocation of an open stream), `webfilter`
  (block, allow, categories, safe-search CNAME, CNAME cloaking, upstream
  failure → SERVFAIL, TCP, SNI peek).
- Server: specs for the document builder and its signing bytes, the
  decision inputs (device state SQL), registration, and the admin routes.
- Local pilot CI: a gateway container and an internal app container on a
  Docker network the agent's namespace cannot reach directly; the real
  Linux agent reaches the app only through its proxy and the gateway; a
  policy deny and isolation block it; the DNS filter blocks a listed test
  domain and resolves others.

# Zero-trust access without VPN: access broker and app connectors

Lane: zta · Decision 17 item 6 · SME design v1.3 section 7, A.4 ZTA-01 and
ZTA-02, risk R16 · 24 Dec 2026

Status: design, committed before the code. It completes the "relay (phase
2)" that `ZTNA-SWG-DESIGN.md` section 3.5 left open, in the shape the SME
design asks for.

## 1. What the SME design asks for

| SME (section 7, A.4) | This design |
| --- | --- |
| An internet-facing **access broker**, the only internet-facing part | `cmd/accessbroker`: one public listener for devices, one for connectors; no admin endpoint on either |
| **App connectors** beside each internal app, outbound-only links to the broker, no inbound firewall opening | `cmd/accessconnector`: listens on nothing. It dials the control plane (enrolment, signed configuration) and the brokers, and dials only the app targets its signed configuration lists |
| The broker joins a laptop to the connector only after identity + MFA, device posture and policy all pass, default deny | The broker decides every stream with the existing decision engine (`internal/accesspolicy`, the same rules, IdP tickets and posture data as the gateway) and only then opens a stream to a connector |
| Access client: WireGuard in the agent | **Not WireGuard.** The agent is standard-library Go only (decision 17), so it keeps its TLS 1.3 + HTTP/2 tunnel (`ZTNA-SWG-DESIGN.md` 3.4). The broker speaks exactly that tunnel, so the agent change is one policy field |
| Every attempt logged: user, laptop, application, decision | One `access_connection` event per attempt from the broker (`module: accessbroker`, `decided_by: broker`), with the IdP user, device, app, decision, reason, rule and connector |
| Access withdrawn when posture fails (ZTA-02.2, "[to agree] minutes") | The broker re-decides **open** streams on every signed document and on a timer; the per-broker setting `withdraw_within_seconds` (default 60, 10–900) sets the poll and re-check interval. Section 6 |
| R16: own zone, hardening review, pen test, posture and MFA on every request | Section 8 (threat model), section 9 (pen-test scope for SEC-08), `DEPLOY-SERVER.md` section 14 (zone, DNS, certificates) |

## 2. Why a new `cmd/accessbroker`, not an evolved `accessgw`

The gateway and the broker share the decision engine and the device-side
tunnel; they differ in where they sit and what they may do.

- **The gateway dials internal targets.** It must sit inside the network
  and holds the code that resolves internal names and opens TCP
  connections to them. The broker must **never** be able to reach an
  internal address: it holds no target dialer at all. A broker that is
  taken over can at most ask a connector for a target that the
  connector's own signed list allows (section 8, T7).
- **Attack surface.** `accessgw` also carries the remote-assistance relay
  and its viewer listener. The broker binary carries neither, so the code
  reachable from the internet is: TLS, the HTTP/2 server, one handler.
- **Hardening that would be wrong for the gateway.** Per-IP handshake
  limits, connection caps and the stricter timeouts belong at the internet
  edge; the gateway's direct mode on the corporate network keeps its
  behaviour.
- **Reuse, not copies.** `internal/accesspolicy` (decision, signing,
  matching), `internal/agent` (enrolment, renewal, signed calls, event
  upload) and the tunnel framing are shared. The gateway stays for direct
  mode (devices on the corporate network) and for the assist relay.

## 3. Architecture

```
 laptop (agent)                    broker zone (internet-facing)          internal network
 ┌──────────────────────┐          ┌──────────────────────────────┐       ┌────────────────────────┐
 │ app → PAC/SOCKS/fwd  │  TLS1.3  │ accessbroker                 │ TLS1.3│ accessconnector        │
 │ access module ───────┼─────────►│  :443 devices (device cert)  │◄──────┼─ dials out, keeps the  │
 │  pins broker cert    │  h2      │  :8443 connectors (conn cert)│  h2   │  link, reconnects      │
 └──────────────────────┘ outbound │  decides each stream         │outbound│  dials ONLY listed    │
                                   │  pairs it to a connector     │       │  targets ──► app:port  │
                                   └──────────────┬───────────────┘       └───────────┬────────────┘
                                                  │ outbound mTLS                     │ outbound mTLS
                                                  ▼                                   ▼
                                       control plane (private): signed broker document, signed
                                       connector configuration, events, health
```

Nothing dials into the internal network. The broker zone accepts two
inbound ports from the internet; the control plane accepts the broker's
and the connectors' outbound mTLS calls on its existing agent endpoint.

### 3.1 Device ↔ broker

Unchanged from the gateway tunnel (`ZTNA-SWG-DESIGN.md` 3.4): one TLS 1.3
connection with ALPN `h2` and the device's enrolment certificate, one
HTTP/2 stream per application connection, `POST /v1/tunnel` with
`x-siq-app`, `x-siq-target` and the optional `x-siq-access-ticket`. The
answers are the same (`200`, `403 x-siq-deny`, `502 x-siq-error`, `503
policy_stale`) plus `429 x-siq-deny: rate_limited` and `502 x-siq-error:
connector_unavailable`.

The agent trusts **exactly** the broker certificate its signed `access`
policy section carries (`gateways[].certificate_pem`, `kind: broker`).

### 3.2 Connector ↔ broker: reversed HTTP/2

The connector dials the broker's connector listener: TLS 1.3, ALPN `h2`,
its own enrolment certificate as client certificate, the broker
certificate from its **signed configuration** as the only root. After the
handshake the HTTP/2 roles are reversed: the broker is the HTTP/2
**client** and the connector the **server** on that connection. For each
paired device stream the broker opens one stream:

```
:method POST   :path /v1/connect
x-siq-app:        <app id>
x-siq-target:     <host>:<port>
x-siq-connection: <broker's connection id, for logs>
DATA →            device bytes (END_STREAM = device half-close)
← 200             target connected; DATA carries the app's bytes
← 403 x-siq-deny: not_an_app | policy_stale     (the connector's own check)
← 502 x-siq-error: dial_failed | blocked_target
```

Why reversed HTTP/2 and not a long-poll pool or a custom multiplexer:

- Streams are opened on demand: no pool of parked requests to size, no
  pairing delay.
- Flow control, stream reset, GOAWAY and PING come from `net/http`'s
  HTTP/2 (standard library), as on the device side.
- Both directions stream: request DATA carries the device's bytes, response
  DATA carries the app's bytes; a reset in either direction aborts one
  connection.

Liveness: HTTP/2 PING every 15 s on idle links (both sides), dead after
15 s without an answer; the connector then reconnects with exponential
backoff and jitter (1 s doubling to 60 s).

### 3.3 Pairing and availability

The broker's signed document lists, per connector: id, enrolled device id,
current certificate fingerprints, and the apps it serves (the console's
connector-to-app mapping). For an allowed stream to app A the broker takes
the live connector links that serve A and picks the one with the fewest
open streams. If that link fails **before** the connector answered
(connection gone), it tries the next one; once a connector has answered
(even `502 dial_failed`) there is no retry. More than one connector per
app gives availability; a connector may keep up to 4 links per broker, and
brokers can run side by side behind DNS (each connector links to every
broker its configuration lists).

No live connector for A: `502 x-siq-error: connector_unavailable`, logged
like every attempt.

### 3.4 TLS termination at the broker

The device's TLS ends at the broker, and the broker opens a separate TLS
link to the connector. The broker therefore sees the application bytes
inside the tunnel. That is needed for the SME's "broker checks every
request" (identity, MFA and posture travel in the tunnel request), and is
the same trust ZPA places in its brokers. Most internal apps are HTTPS or
another TLS protocol, which stays end to end between the client and the
app. `ZTNA-SWG-DESIGN.md` 3.5 had sketched a blind relay with decisions at
the gateway; we do not build that, because then the internet-facing part
could not refuse unauthenticated users before they reach the internal
network, which is the point of R16's "posture and MFA on every request".

## 4. The broker (`cmd/accessbroker`)

### 4.1 Registration

Like the gateway (`ZTNA-SWG-DESIGN.md` 3.1):

1. Console, Access → Brokers → Create: id, the public `host:port` devices
   dial and its TLS name, the `host:port` connectors dial and its TLS name
   (may be the same host, different port), and `withdraw_within_seconds`.
   The server returns, once, a one-time registration code (SHA-256 stored,
   24 h) and a single-use enrolment token for device group
   `access-brokers`.
2. `accessbroker serve -register-if-needed` enrols with the token (CSR,
   device CA certificate, command key), creates its TLS key (ECDSA P-256)
   and a self-signed certificate for `-names`, and calls `POST
   access-broker/register` with the code and the certificate. The server
   checks that the certificate holds both TLS names and that the device
   enrolled in group `access-brokers`, then binds and burns the code.
3. `POST access-broker/session` every few seconds (outbound mTLS) with
   counters; the answer is the signed broker document.

### 4.2 The signed broker document

Signed bytes (command key), each field `<decimal byte length>:<bytes>\n`:

1. `securityiq-access-broker-v1`
2. `broker_id`
3. `version` (decimal, never decreases)
4. `issued_at`, 5. `expires_at` (Unix seconds; lifetime 15 minutes)
6. lowercase hex SHA-256 of the document bytes

Document, `format: "securityiq.access-broker/v1"`:

- `broker_id`, `version`, `issued_at`, `expires_at` (equal to the signed
  values)
- `apps`, `rules`, `devices`: the access policy v2 fields (rules with IdP
  users and groups, device rows with live access tickets), restricted to
  apps whose route is `broker`
- `connectors`: `{id, device_id, cert_sha256[], apps[]}` for every enabled,
  registered connector
- `settings`: `{withdraw_within_seconds, recheck_seconds}`

The broker refuses a document for another broker id, with a lower version,
an invalid signature or an expired lifetime. With no valid document, or
when the held one expires, every stream is refused with `503 policy_stale`
and connector links are refused at the handshake: **fail closed**.

### 4.3 Decision per stream

In order, first failure wins:

1. Rate limit for this device (`429 rate_limited`).
2. `accesspolicy.Decide` with the broker document's apps, rules and
   devices: `policy_stale`, `unknown_device` (device or certificate
   fingerprint not listed), `not_an_app`, `device_isolated`, rule match
   with IdP user and groups, MFA, agent health, state age, posture age,
   posture pass, default deny (`no_matching_rule`, `user_signin_required`,
   `user_not_permitted`). Exactly the gateway's table
   (`ZTNA-SWG-DESIGN.md` 3.3, `IDENTITY.md` 8.4).
3. A live connector serving the app (`connector_unavailable`).
4. The connector's answer (`not_an_app` / `dial_failed` /
   `blocked_target` from its own checks).

The device cannot assert anything the decision uses: posture, isolation,
health and users come from the control plane; the user comes from the
access ticket, whose SHA-256 must be listed for this device and this
certificate.

### 4.4 Hardening (internet-facing)

| Area | Rule |
| --- | --- |
| Listeners | Public: `-listen` (devices) and `-connector-listen` (connectors). Health on `-health-listen`, refused unless loopback. No admin, metrics, debug or pprof endpoint on a public listener |
| TLS | TLS 1.3 only, ALPN `h2` only, `RequireAndVerifyClientCert` against the tenant device CA; then the leaf fingerprint must be listed in the current signed document (devices on the device listener, connectors on the connector listener), checked in `VerifyConnection`, so an unknown certificate is refused **inside the handshake** |
| Unauthenticated work | Nothing beyond the TLS handshake: no HTTP is parsed before the client certificate verifies |
| Per-IP limits | Handshake rate (token bucket, 20/s burst 60) and concurrent connections (default 128) per source address; over the limit the TCP connection is closed before the handshake |
| Global caps | Concurrent connections (default 10,000 device, 1,000 connector); accept loop backs off when full |
| Per-device limits | ≤ 4 concurrent TLS connections, ≤ 256 concurrent streams per connection (HTTP/2 `MAX_CONCURRENT_STREAMS`), new streams 50/s burst 200 |
| Timeouts | Handshake 10 s; request headers 10 s; idle connection 5 min; HTTP/2 PING after 30 s idle, dead after 15 s; connector stream answer 10 s; header bytes ≤ 16 KiB |
| Inputs | Only `POST /v1/tunnel` (device) is served; everything else is 404 with no body. Header values are length-checked before use; the target must parse as `host:port` |
| Logging | `log/slog` JSON lines on stderr; never the access ticket (only the first 12 hex digits of its SHA-256), never application bytes |
| Fail closed | Stale or missing document: every stream 503, connector handshakes refused; open streams re-decided on every document and every `recheck_seconds` |
| Process | Runs as an unprivileged user, read-only root file system in the container, only its state directory writable; standard library only |

### 4.5 Events

The broker uploads (through `POST events`, as its own enrolled device) one
`access_connection` per attempt: `module: accessbroker`, `raw_event`:
`decided_by: "broker"`, `broker_id`, `decision` (`allow`, `deny`, `error`,
`revoke`), `reason`, `client_device_id`, `client_cert_sha256`, `app_id`,
`rule_id`, `user`, `mfa`, `ticket` (reference only), `connector_id`,
`target`, `bytes_up`, `bytes_down`, `duration_ms`, `setup_ms` (time from the
device's request to the connector's answer), `policy_version`. No event
schema change: `access_connection` exists (schema 2.3.0).

## 5. The connector (`cmd/accessconnector`)

### 5.1 Enrolment

Console, Access → Connectors → Create: id, name, the apps it serves. The
server returns, once, a single-use enrolment token (device group
`access-connectors`) and a one-time registration code. `accessconnector
serve -register-if-needed` enrols with the token, calls `POST
access-connector/register` with the code, and from then on only polls
`POST access-connector/session` (outbound mTLS, every 10 s) with its
health. The answer is its signed configuration.

### 5.2 Signed configuration

Signed bytes: `securityiq-access-connector-v1`, `connector_id`, `version`,
`issued_at`, `expires_at`, SHA-256 of the document. Document `format:
"securityiq.access-connector/v1"`:

- `apps`: `{id, name, hosts[], ports[]}`: the apps mapped to this
  connector, with the same host and port syntax as the access policy
- `brokers`: `{id, address, server_name, certificate_pem}`: where to dial
  and the only certificate to trust for each broker

Lifetime 15 minutes. Expired: the connector answers every stream `403
policy_stale` and keeps no new links.

### 5.3 What it dials (no open proxy)

For `POST /v1/connect`, the connector:

1. requires a fresh configuration (`policy_stale`);
2. requires `x-siq-app` to be an app in its configuration and
   `x-siq-target` to be inside that app's hosts and ports (`not_an_app`);
3. resolves names with its own resolver and never dials loopback,
   link-local, unspecified or multicast addresses (`blocked_target`); for
   a CIDR app the resolved address must be inside the block;
4. dials with a 10 s timeout and copies bytes both ways.

Nothing in the stream can choose another destination: the target must be
inside an app the control plane signed for this connector. A broker that
asks for anything else gets `403 not_an_app`, and the connector logs it.

### 5.4 Health

Every session poll carries: config version, per broker `{state:
connected|connecting|backoff, links, since, last_error}`, open streams,
counters (allowed, refused, dial errors, bytes). The console shows the
connector as online when it polled within 60 s and has at least one live
broker link.

## 6. Withdrawal when posture fails (ZTA-02.2)

- A posture failure reaches the control plane with the next posture report
  or heartbeat (`max_posture_age_seconds` on the rule makes a stale report
  itself a failure).
- The broker polls every `min(10, withdraw_within_seconds / 3)` seconds
  (at least 2) and re-checks open streams every `recheck_seconds` =
  `min(5, withdraw_within_seconds / 6)`; a stream that is now denied is
  reset (RST_STREAM) on both sides and logged with `decision: revoke`.
- So access is withdrawn within `withdraw_within_seconds` of the control
  plane knowing about the failure. The SME's "[to agree] minutes" is this
  setting; the pilot proves 60 s.

## 7. Server, console and agent changes

- **Migration (additive, forced RLS):** `access_broker`,
  `access_connector`, `access_connector_app`; `access_app.route`
  (`gateway` default, or `broker`).
- **Admin routes** (`admin/access/…`): `brokers` (list, create,
  enable/disable), `connectors` (list, create, set apps, enable/disable),
  `zta` (apps with route and the connectors serving each, with status),
  and `connections?by=broker` for the access log.
- **Device-authenticated routes:** `access-broker/register`,
  `access-broker/session`, `access-connector/register`,
  `access-connector/session`.
- **Agent `access` section:** `gateways[].kind` (`gateway` default, or
  `broker`). Apps with route `broker` list the registered brokers as their
  gateways; the agent dials them exactly as gateways, events say
  `decided_by: broker`. Standard library only; the loopback proxy, PAC and
  SOCKS stay as they are.
- **Console, Access page:** brokers (state, addresses, last poll, policy
  version, counters), connectors (state, broker links, apps, last seen),
  apps with their route and serving connectors, and the access log (user,
  laptop, application, decision, reason, via).

## 8. Threat model (R16)

Assets: internal applications; the device and user identities; the
decision data (posture, tickets) in the broker document; the broker and
connector private keys.

| # | Threat | Mitigation | Residual |
| --- | --- | --- | --- |
| T1 | Internet scanning and unauthenticated probing | TLS 1.3 with a required device-CA client certificate whose fingerprint is in the signed document; no HTTP before that; one route; no banners or admin endpoints | The TLS stack itself (Go `crypto/tls`) is exposed; keep Go patched (SEC-06 dependency scan covers the toolchain) |
| T2 | Volumetric and handshake floods (DoS) | Per-IP handshake rate and connection caps, global caps, short handshake and header timeouts; deploy behind a cloud DDoS service (section 14 of `DEPLOY-SERVER.md`) | A large distributed flood can still exhaust bandwidth; a TCP/TLS pass-through DDoS layer is required in production, not a TLS-terminating WAF |
| T3 | Stolen device certificate and key | Fingerprint must be current in the signed document (revocation applies within one poll); posture, isolation and agent health from the control plane; IdP ticket bound to the certificate | A key stolen from a healthy, running device can be used from elsewhere until revoked or until the ticket expires; MFA ticket lifetime bounds it |
| T4 | Stolen access ticket | Ticket only counts with the device certificate it was issued for; SHA-256 compared in constant time; never logged | Ticket + certificate + key stolen together = the user's access until revocation |
| T5 | Forged or replayed policy (broker or connector) | Command-key signatures with their own signing domains, rollback refused, 15-minute lifetime, fail closed when stale | Command-key compromise is out of scope here (KMS/HSM, SR-22 rotation) |
| T6 | Rogue connector (attacker with a connector enrolment) | Connector links need a certificate listed as a connector in the signed document; the broker only sends a connector streams for apps mapped to it in the console | A rogue enrolled connector mapped to an app sees that app's traffic; mapping changes are audited and need `endpoint:agent_manage` |
| T7 | Broker compromise (code execution on the broker) | The broker has no route or credentials into the internal network and no target dialer; connectors only dial targets of their own signed configuration; the broker's command key is verification-only | An attacker on the broker can read and alter tunnelled bytes of users connected at that time (TLS ends there; inner TLS of HTTPS apps still protects them), and can reach every app target that connectors serve. Detect via the connector-side refusal log and the broker host's EDR |
| T8 | Open proxy into the internal network via the connector | Target must be inside a signed app; names resolved by the connector; loopback, link-local, multicast and unspecified addresses refused | An app defined by a wide CIDR block exposes the whole block: review app definitions |
| T9 | Lateral movement from a user's device | Per-app, per-port access only; default deny; per-device stream rate | TCP only; within an allowed app port the user has normal app access |
| T10 | Resource exhaustion by an authenticated device | Per-device connection, stream and rate limits; bounded buffers (32 KiB per direction per stream) | — |
| T11 | Downgrade or weak crypto | TLS 1.3 only; pinned certificates on every hop (device→broker, connector→broker); no `InsecureSkipVerify` | — |
| T12 | Log tampering or missing records | The broker's events are the authoritative record; uploaded as its own device; the device's own event is secondary | Events queued in memory during a control-plane outage are lost if the broker restarts (bounded queue, 10,000) |
| T13 | Information leakage in errors | Deny reasons are a closed set; unknown paths 404 with no body; nothing before the handshake | Deny reasons tell an authenticated device why it was refused (needed for support) |
| T14 | Control plane unreachable | Fail closed after the document's 15-minute lifetime | Availability depends on the control plane, by design |

## 9. Penetration test scope (SEC-08, before go-live)

In scope:

1. Broker public listener (devices) and connector listener, from the
   internet: TLS configuration, client-certificate handling, handshake and
   connection floods, HTTP/2 abuse (rapid reset, SETTINGS and
   CONTINUATION floods, flow-control starvation, oversized headers).
2. Authenticated device: attempts to reach unlisted apps, ports and hosts;
   target strings (encoded names, IPv6 forms, CIDR edge cases, names that
   resolve to loopback or link-local); replayed and cross-device tickets;
   behaviour while isolated or with failing posture; withdrawal timing.
3. Connector: redirect attempts (from a compromised broker position),
   SSRF through name resolution, behaviour with a stale or forged
   configuration, reconnect storms.
4. Enrolment and registration: reuse of tokens and codes, registration of
   a broker or connector with the wrong device group, certificate swap.
5. Policy documents: tampering, rollback, expiry, wrong broker or
   connector id.
6. Logging: every attempt recorded with user, laptop, app and decision.

Out of scope (covered elsewhere): the control-plane API (SEC-08 platform
test), the agent on the laptop (agent test), the IdP.

Deliverables the testers get: this document, the deployment layout, a
broker and a connector in a staging zone, two test devices (one healthy,
one failing posture), test IdP users (with and without MFA, in and out of
the group).

## 10. Testing

- Go: `internal/accessbroker` (decision and pairing; denied without
  ticket, without MFA, outside the group, posture failing; unknown
  certificate refused in the handshake; stale document; rate limits;
  connector failover; revocation of an open stream; broker restart and
  connector reconnect; a load test of concurrent streams with setup
  latency), `internal/accessconnector` (no redirect to an unlisted
  target, forbidden addresses, stale configuration), signing-bytes golden
  vectors shared with the server.
- Server: document builders and signing bytes, registration refusals,
  admin validation.
- Local pilot (`ci/scope-zta.mjs`): a broker container (pilot network,
  published to the agent namespace), a connector container (pilot and an
  internal network), an internal app reachable only from the internal
  network; the real agent reaches the app through broker → connector with
  an MFA ticket and healthy posture; refused without a ticket, without
  MFA, outside the group and with failing posture; a port scan shows no
  path from the device network to the internal network and no listening
  port on the connector; a connector refuses an unlisted target; broker
  restart and connector reconnect; withdrawal of an open stream when
  posture fails; concurrent streams with setup latency.

## 11. Limits

- TCP only, proxy-aware clients or loopback forwards (as the gateway).
- No global points of presence: we run brokers ourselves (Azure regions).
- The broker sees tunnelled bytes (section 3.4).
- Not run on a Windows VM in this lane: the agent change is one field and
  portable Go; broker and connector are Linux services.

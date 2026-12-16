# SecurityIQ network scanner

Decision 14, item 1b: an in-house network vulnerability scanner for Quest
Global's internal ranges. It replaces the network-scanning part of Falcon
Spotlight and the open-source scanner the product used before decision 13.

| Piece | Where |
| --- | --- |
| Scanner node | `agent/securityiq-agent/cmd/scanner` (binary `securityiq-scanner`) |
| Job verification, scope, checks | `agent/securityiq-agent/internal/netscan` |
| Control plane | `services/security-api/src/modules/network-scan` (migration `1736010000000-NetworkScan`) |
| Console | Vulnerability page, "Network scans" (`apps/security-web/src/components/netscan`) |
| Wire format and signing bytes | `docs/agent/WIRE.md`, "Network scanner" |
| CI proof | `.github/workflows/netscan.yml`, `deploy/local-pilot/ci/netscan-e2e.mjs` |

## How a scan happens

1. An administrator (`config:write`) approves a CIDR range for scanning,
   with a label. This is audited (`network_scan.range_approved`). Ranges
   wider than /8 (IPv4) or /112 (IPv6), and multicast or unspecified
   ranges, are refused.
2. Someone with `endpoint:agent_manage` creates a **scanner token**: a
   single-use agent enrolment token in device group `network-scanners`,
   valid for 7 days, shown once.
3. The scanner node starts with that token, enrols through the normal
   agent-control enrolment (CSR, client certificate, command key), and
   registers. Only a device enrolled with a scanner token can register;
   an ordinary agent cannot pull scan jobs.
4. Someone with `scan:execute` clicks **Start scan** (or creates a
   **schedule**). Targets must lie inside an active approved range and
   inside the scanner's own `--allow` list, or the request is refused.
5. A **different person** with `response:approve` approves it. The API
   refuses self-approval, and a table CHECK enforces it too. A schedule is
   approved once; each job it creates carries `schedule:<id>` as its
   approval.
6. When the window opens, the scanner's poll gets the job, **signed at
   dispatch** with the tenant's command key over the
   `securityiq-scan-job-v1` signing bytes. The scope is checked again at
   dispatch: a range retired since approval cancels the job.
7. The scanner verifies the job (below), acknowledges it (`running`, or
   `refused` with the reason), runs it and uploads the result. Findings go
   into the shared `vulnerability` table.

## Safety guarantees

What the scanner node enforces, whatever the server sends:

- **Verified jobs only.** The node refuses a job unless every check passes:
  - the command-key signature (Ed25519, or ES256 `r||s`) over the signing
    bytes;
  - its own scanner id and tenant;
  - a known job id, and no job id it has accepted before (a durable replay
    store; a corrupt store stops the node);
  - a profile from the closed set;
  - an approval reference;
  - `not_before <= now <= expires_at <= not_after`, a window of at most
    24 hours, `issued_at` not in the future;
  - rates within the hard ceilings: 2,000 probes/s in total, 100 probes/s
    per host, 256 connections, top-ports at most 128;
  - every approved range inside the node's `--allow` list, every target
    range inside an approved range, at most 65,536 addresses.

  Any failure refuses the whole job (fail closed). There is no default key,
  no default allow list and no unsigned mode.
- **Scope on every probe.** Every connection goes through one `Prober`,
  which:
  - checks the address against the verified scope again;
  - refuses names that resolve outside the scope (logged as
    `refused-scope`);
  - waits for the global and per-host token buckets;
  - limits open connections to the job's concurrency;
  - stops at the end of the window, with the job reported as `partial`.
- **Nothing is executed.** A job is data: targets, a profile, rates and a
  window. It never names a command, a script, a plugin or a payload (CLAUDE.md
  rule 1). The node starts no processes.
- **Non-destructive checks.** Each check sends only:
  - a protocol greeting;
  - read-only requests: HTTP GET, Redis `INFO server`, MongoDB `buildInfo`
    and `listDatabases nameOnly`, an LDAP root DSE search, SMB
    `NEGOTIATE`, RDP connection requests, PostgreSQL `SSLRequest`;
  - TLS handshakes.

  There is no exploit code, no password guessing and no flooding. The one
  login attempt is anonymous FTP, and only when the job sets
  `allow_anonymous_ftp`, which only the standard profile may set. Each
  connection reads at most 64 KiB. HTTP bodies are matched against fixed
  markers and never stored, so an exposed `.env` file is reported without
  its content.
- **No trust shortcuts.** TLS checks never skip certificate verification:
  - handshakes use an empty root pool, and the presented certificates are
    read from the verification error;
  - HTTPS checks pin the exact leaf certificate the TLS check saw.

  `InsecureSkipVerify` appears nowhere (`TestNoSkipVerifyInReleaseBuild`).
- **Audit.** Every probe is written to
  `<state>/probes/<job>.jsonl` (0600) before it is sent: time, host, port,
  check and outcome. The result carries the log's SHA-256 and count, which
  the server stores with the job. The server audits:
  - ranges, tokens and registration;
  - requests, approvals, rejections, cancellations and dispatch;
  - acknowledgements, results, expiry and revocation.

The server adds the following:

- results are filtered to the job's approved ranges; anything else is
  dropped and counted;
- only the scanner a job was dispatched to may report on it, and only
  once;
- a dispatched job expires 15 minutes after issue if it is not started.

## Profiles

| Profile | What it does |
| --- | --- |
| `discovery` | Live hosts and open TCP ports. Discovery is a TCP connect sweep of 12 common ports (a reset counts as alive), plus an unprivileged ICMP echo on Linux when the node's group is in `net.ipv4.ping_group_range`. Then a TCP connect scan of the top N ports. No application payload. |
| `standard` | Discovery, then for every open port: a service fingerprint with CPE (SSH, HTTP(S), SMTP, FTP, MySQL/MariaDB, PostgreSQL, Redis, MongoDB, LDAP, SMB, RDP). Also TLS, HTTP and weak-configuration checks. The check ports (21, 22, 23, 25, 80, 443, 445, 3389, 3306, 5432, 6379, 27017, 389, 636, 8080, 8443) are always included. |
| `tls-only` | Discovery, then the TLS checks on every open port that is not a known plain-text protocol. |
| `web` | Decision 15 (web scans, `POST /api/v1/vulnerability/web-scans`): discovery, then only the HTTP and HTTPS ports (`WebPorts`), and on each the HTTP checks below. HTTPS uses the leaf certificate the handshake presented, pinned. GET only, no body, no credentials, no cookies, a fixed list of paths: no exploits, no fuzzing, no credential guessing. The server banner's CPE goes through the CPE to CVE matcher as for `standard`. |

### Checks and findings

| Check id | Type | Severity |
| --- | --- | --- |
| `tls.legacy_protocol` (TLS 1.0/1.1 accepted) | misconfiguration | medium |
| `tls.weak_cipher` (RC4 or 3DES accepted) | misconfiguration | medium |
| `tls.cert_expired` / `tls.cert_not_yet_valid` / `tls.cert_expiring` (< 30 days) | misconfiguration | high / medium / low |
| `tls.self_signed` | misconfiguration | medium |
| `tls.hostname_mismatch` | misconfiguration | medium for a named target, low for an address |
| `tls.weak_key` (RSA < 2048, ECDSA < 256) / `tls.weak_signature` (MD5, SHA-1) | misconfiguration | medium |
| `http.security_headers` (X-Content-Type-Options, X-Frame-Options or CSP frame-ancestors, CSP; HSTS on HTTPS) | misconfiguration | low |
| `http.default_page` (nginx, Apache, IIS, Tomcat default pages) | exposure | low |
| `http.exposed_git`, `http.exposed_dotenv`, `http.actuator_env` | exposure | high |
| `http.server_status`, `http.tomcat_manager`, `http.phpmyadmin` | exposure | medium |
| `http.directory_listing` (directory index on `/`) | misconfiguration | medium |
| `http.outdated_server` (nginx < 1.24, Apache httpd < 2.4, IIS < 10, lighttpd < 1.4, Jetty < 10) | misconfiguration | medium |
| `http.jenkins_script_console` (`/script` without sign-in), `http.jupyter_open` (`/tree` without token) | exposure | critical |
| `http.actuator_heapdump` (`/actuator` lists `heapdump`; the dump itself is never requested) | exposure | high |
| `http.jenkins` (`X-Jenkins`), `http.kibana` (`kbn-*` headers), `http.webmin` (`MiniServ`), `http.solr_admin` | exposure | medium |
| `http.grafana` (`/api/health`), `http.wordpress_login` | exposure | low |
| `smb.v1_enabled` (SMB1-only NEGOTIATE accepted) | misconfiguration | high |
| `smb.signing_not_required` | misconfiguration | medium |
| `rdp.nla_not_required` (TLS without CredSSP; high if standard RDP security is accepted) | misconfiguration | medium / high |
| `telnet.open` | exposure | high |
| `ftp.cleartext` / `ftp.anonymous` | exposure / misconfiguration | medium / high |
| `redis.no_auth`, `mongodb.no_auth` | exposure | critical |
| `postgres.no_tls`, `smtp.no_starttls` | misconfiguration | low |
| `ssh.protocol_v1` | misconfiguration | high |

Each open port is also reported with service, product, version and CPE
(`network_scan_host.ports`).

### Findings and CVEs

Findings are rows of `vulnerability`, the findings store shared with the
agent CVE-matching work:

- `source_system = 'securityiq-netscan'`;
- `finding_type` is `exposure`, `misconfiguration` or `vulnerability`;
- `cpe` and `host_address` are set;
- `detection_method = 'netscan:<check id>'`;
- `scan_report_id` is the job id;
- `cvss` is 0, because these are not CVEs;
- `device_id` is the enrolled endpoint whose IP is the address, when exactly
  one matches, else `host:<address>`.

A later **completed** scan of a host closes (`resolved`, with `validated_at`
and `validation_report_id`) the earlier findings it no longer sees, limited
to what its profile checks. A finding seen again is reopened.

CPE to CVE: each port's CPE is matched against the feed tables of the
agent CVE matching (vuln-intel: `vuln_cpe_match`, `vuln_cve`, `vuln_kev`,
filled from NVD by the scheduled import or an offline bundle), through
`network-scan/cpe-cve-matcher.ts` (the `NETSCAN_CVE_MATCHER` provider). The
rules are the agent's own conservative ones: vendor and product must be
identical, the version and every bound must compare as dotted numbers, and
"every version" criteria are not used. Each match becomes a
`vulnerability` finding (`finding_type` vulnerability) with the CVE, its
CVSS (or medium when NVD has no score, said in the description), the KEV
flag and the CPE. Medium confidence: a banner can hide a backported fix.
The job summary says `cve_matching: matched`. Without NVD data imported,
no CVEs are reported.

## Deployment and network placement

- Run one scanner node per network segment that needs scanning, inside the
  internal network. It is a Linux VM or container, standard-library Go,
  with no inbound ports. It needs:
  - outbound HTTPS to the control plane's mTLS agent endpoint (the agent
    proxy, as for agents);
  - TCP to the ranges it scans;
  - ICMP is optional.

  Place it where it can reach the targets without crossing a NAT that would
  hide their real addresses. Do not place it in the DMZ facing the
  internet.
- Run it as a dedicated unprivileged service account. No root and no raw
  sockets are needed. For ICMP discovery, add the account's group to
  `net.ipv4.ping_group_range`.
- Start it:

  ```bash
  SECURITYIQ_ENROLMENT_SECRET=<scanner token, first start only> \
  securityiq-scanner serve --server https://<agent proxy>:8443 --ca /etc/securityiq/ca.pem \
    --state /var/lib/securityiq-scanner --allow 10.20.0.0/16,10.30.0.0/16
  ```

  - `--allow` is the node operator's own limit. Set it to the segment the
    node serves, and change it only through change control.
  - The state directory gets the same ownership checks as the agent's.
  - Keep the probe logs (`probes/*.jsonl`) for as long as your audit policy
    requires: they are the evidence of what was sent.
- Firewall and IDS teams should allow-list the scanner nodes' addresses. The
  HTTP checks send `User-Agent: SecurityIQ-NetworkScanner/1 (+authorised
  internal scan)`.
- Defaults are conservative: 200 probes/s in total, 20 per host,
  64 connections, top 100 ports and a 4-hour window. Lower them for fragile
  networks, such as OT and old printers.

## Change control

| Change | Who | Record |
| --- | --- | --- |
| Approve or retire a range | `config:write` (platform administrators) | `network_scan.range_approved` / `range_retired` |
| Enrol or revoke a scanner node | `endpoint:agent_manage` | `scanner_token_created`, `scanner_registered`, `scanner_revoked` (also revokes its certificates) |
| A node's `--allow` list | The node's operator, through change control | Reported on every heartbeat and shown in the console |
| Request a scan or schedule | `scan:execute` (Endpoint Security) | `job_requested` / `schedule_requested` |
| Approve | `response:approve` (CISO, business owner), never the requester | `job_approved` / `schedule_approved` |
| New check or profile | Code change to `internal/netscan` with tests; profile names are a closed set on both sides | PR review |

## Known limits

- **CVE matching.** Version-based CVEs need NVD data imported (online or
  offline bundle). Banner versions do not show distribution backports, so a
  patched Debian or RHEL service can be reported as affected (medium
  confidence).
- **TLS coverage.**
  - SSLv3 and SSLv2 cannot be detected: the Go TLS stack does not speak
    them.
  - Weak-cipher detection covers RC4 and 3DES only.
- **Discovery and fingerprints.**
  - TCP only: no UDP services such as SNMP or DNS.
  - Hosts that drop all 12 discovery ports and ICMP are not found.
  - Version detection is limited to banners and greetings.
- **Identity and keys.**
  - A scanner is a device identity. It appears in the agent fleet list
    (group `network-scanners`) and never sends agent heartbeats.
  - Command-key rotation is not followed by the scanner. After a rotation's
    grace period it must re-enrol.
- **Running jobs.**
  - A running job cannot be stopped from the console; it ends at its window
    or when the node stops.
  - Results are limited to 5 MiB per job. The node drops banners first,
    then truncates and marks the job `partial`. The local probe log always
    has everything.
- **Testing.** The scanner has run in unit tests and CI (docker test
  targets) only, not yet on the Quest Global network.

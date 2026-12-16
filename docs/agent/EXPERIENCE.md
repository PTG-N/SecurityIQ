# Digital experience monitoring (batch D1, decision 14)

**Replaces:** Zscaler ZDX and the endpoint experience and performance views
of ManageEngine Endpoint Central, for Quest Global internal devices only.

**Status:** design, written before the code so that HR and the works
councils can review exactly what is collected. If this document and the
code disagree, the code is the bug.

The agent module is `experience`. It is **read-only**: it changes nothing on
the device, handles no command and runs no program. Its data reaches the
server as two event types, `experience_sample` and `experience_probe`, and
is stored only as aggregates (section 6).

## 1. What is collected

### 1.1 Never collected

The module has no code path that reads, and no event field that could carry:

- window titles, the foreground application or which application has focus;
- URLs, domain names or IP addresses the user visits (the only network
  targets are the ones an administrator lists in the signed policy, and
  the device's own default gateway and DNS server);
- keystrokes, mouse activity, idle time, screenshots, screen or camera
  content, clipboard;
- file names, document names, paths or file contents (see 1.3 for the one
  place a file *name* is read on the device and what is kept of it);
- per-user application usage time, or which user ran which application;
- user names, account ids, e-mail addresses, Wi-Fi network names (SSID),
  BSSIDs, MAC addresses, or the location of the device;
- the contents of any HTTP response (probe bodies are discarded unread
  except for counting bytes).

Every event still carries the fields every agent event carries (device id,
host name, time); `user_name` is never set on experience events.

### 1.2 Device health (`experience_sample`, one per device per report interval)

Values are aggregated on the device over the report interval (default 5
minutes) from readings taken every sample interval (default 60 seconds).
Only the aggregates leave the device.

| Field | Meaning | Windows | Linux | macOS |
| --- | --- | --- | --- | --- |
| `window_start`, `window_end`, `samples`, `skipped_budget` | The interval, the number of readings taken, and readings skipped because the agent was over its resource budget | | | |
| `cpu_avg_pct`, `cpu_max_pct`, `cpu_source` | Whole-machine CPU busy % (average and highest reading), and how it was measured | GetSystemTimes | `/proc/stat` | load average ÷ CPUs (approximation, `cpu_source: loadavg`) |
| `mem_avg_pct`, `mem_max_pct`, `mem_total_mb` | Memory in use % | GlobalMemoryStatusEx | `/proc/meminfo` (MemTotal − MemAvailable) | `kern.memorystatus_level`, `hw.memsize` |
| `disk_used_pct`, `disk_free_mb` | System volume use | GetDiskFreeSpaceEx (system drive) | statfs `/` | statfs `/` |
| `disk_queue_avg`, `disk_queue_max` | Disk queue length | IOCTL_DISK_PERFORMANCE QueueDepth, physical drive 0 | `/proc/diskstats` weighted I/O time ÷ elapsed time, whole disks | not collected |
| `battery_present`, `battery_charge_pct`, `on_ac` | Battery state | GetSystemPowerStatus | `/sys/class/power_supply` | not collected |
| `battery_health_pct`, `battery_cycle_count` | Full-charge ÷ design capacity; cycle count | not collected (needs a battery device query; later batch) | `energy_full`/`energy_full_design` (or `charge_*`), `cycle_count` | not collected |
| `boot_ms`, `logon_ms`, `post_boot_ms`, `boot_at` | Duration of the last boot, sent once per boot | event 100 of `Microsoft-Windows-Diagnostics-Performance/Operational`: `MainPathBootTime`; `logon_ms` = `BootUserProfileProcessingTime` + `BootExplorerInitTime`; `BootPostBootTime` | `boot_ms` = time from kernel start to the first login service (display manager or `agetty`) starting, from `/proc/<pid>/stat`; no `logon_ms` | not collected |
| `crashes`, `hangs`, `crash_apps` | Application crashes and hangs in the interval, counted per **application name** (at most 20 names, the rest summed) | Application log, `Application Error` 1000 and `Application Hang` 1002: the faulting application's executable name only | file names in the systemd-coredump store `/var/lib/systemd/coredump` and `/var/crash/*.crash`: the program name only | file names in `/Library/Logs/DiagnosticReports` and `/Users/*/Library/Logs/DiagnosticReports`: the process name only |
| `platform`, `os_build` | OS and build, for fleet views by OS build | registry CurrentBuild.UBR | `/etc/os-release` VERSION_ID | `kern.osproductversion` |
| `unavailable` | Names of the fields that could not be measured on this device | | | |

### 1.3 The one file name read on the device

Crash counts on Linux and macOS come from the **names** of crash report
files, because the reports themselves can contain memory and document
content. The module lists the directory, takes the file's modification time,
and extracts the program name (`core.<program>.<uid>.…` →
`<program>`; `Safari-2026-12-14-101010.ips` → `Safari`). The file is never
opened, and neither the file name, the path, the user id in it nor the
home folder it was found in leaves the device: only `{app, crashes, hangs}`
counts. On Windows the executable name comes from the event's
`AppName` field; the module path, the faulting module and the report id
are not kept.

### 1.4 Network experience (in `experience_sample`)

| Field | Meaning | How |
| --- | --- | --- |
| `network_kind` | `wifi`, `wired` or `none` | the interface of the default route (Linux); a connected WLAN interface (Windows); `unknown` on macOS |
| `gateway_subnet` | The default gateway's IPv4 /24 (for example `10.20.30.0/24`), for the fleet view by network | routing table |
| `gateway_rtt_ms`, `gateway_loss_pct` | Round-trip time and loss of 3 ICMP echoes to the default gateway, averaged over the interval | IcmpSendEcho (Windows), raw ICMP socket as root (Linux, macOS) |
| `dns_ms`, `dns_ok` | Time for the device's first configured DNS server to answer one `A` query for the first probe target's host name (not measured when no target has a host name) | one UDP query, built in code |
| `wifi_signal_pct`, `wifi_rssi_dbm` | Wi-Fi signal | WlanQueryInterface (Windows, percent only); `/proc/net/wireless` (Linux) |
| `link_mbps` | Link rate | WlanQueryInterface receive rate (Windows Wi-Fi); `/sys/class/net/<if>/speed` (Linux, wired only) |

No SSID, BSSID or MAC address is read into an event. A home network's
gateway subnet is typically `192.168.0.0/24` or `192.168.1.0/24`, which
identifies nobody.

### 1.5 Synthetic probes (`experience_probe`, one per device per probe round)

An administrator lists up to **32** targets in the signed `experience`
policy section. Every probe interval (default 5 minutes) the device makes
one request to each target and reports, per target:

| Field | Meaning |
| --- | --- |
| `target_id` | The target's id from policy |
| `host` | The target's host name (from policy, not from the response) |
| `via` | `direct`, or `access_gateway` when the request went through the SecurityIQ access module (decision 14, private access) |
| `ok` | The request completed and the status was expected |
| `status` | HTTP status code (0 when none) |
| `dns_ms`, `connect_ms`, `tls_ms`, `ttfb_ms`, `total_ms` | Name lookup, TCP connect, TLS handshake, time to first response byte, total |
| `slow` | `ttfb_ms` above the target's `slow_ms` |
| `bytes` | Response body bytes read (at most `max_body_bytes`, then the connection is closed) |
| `error` | One of `dns`, `connect`, `tls`, `timeout`, `proxy`, `redirect_off_host`, `status`, `budget`, `other` |

The probe is not a browser: it sends a fixed `User-Agent:
SecurityIQ-Experience/1`, no cookies, no credentials, no custom headers and
no request body. The target URL's path and query stay on the device; only
the target id and host are reported.

## 2. Probe safety rules (CLAUDE.md rules 1 and 4)

- `https://` URLs only, with a host, no user information and no fragment;
  at most 2048 characters. Anything else refuses the whole section.
- Methods `GET` and `HEAD` only.
- Certificate verification is always on. The system roots are used; the
  policy may add internal CA certificates (`ca_certificates_pem`, at most
  16) for internal targets. There is no key to turn verification off.
- Redirects are followed only to `https` on the same host and port, at most
  3 times; a redirect anywhere else is not followed and the result is
  `error: redirect_off_host`.
- Per target: one request, `probe_timeout` (default 10 s, at most 30 s)
  for the whole request, at most `max_body_bytes` (default 64 KiB, at most
  1 MiB) read, one connection, closed afterwards (no keep-alive between
  rounds, so each round measures a fresh connect and handshake).
- The environment's proxy settings are ignored. A target with
  `via_access: true` goes through the access module's loopback HTTP proxy
  (`access_proxy`, loopback only) with `CONNECT`, so the TLS session is
  still end to end and verified; the request then measures the path
  through the SecurityIQ access gateway. If the access module is not
  running the result is `error: proxy`.
- Nothing in the policy is executed. The section has no command, script,
  header or body field, and `TestNoGenericExecution` scans the module.
- A probe round is skipped (and counted as `skipped_budget` in the next
  report) while `Runtime.Budget().Allow()` is false.

## 3. Policy section `experience`

Strict: unknown keys refuse the section, so a typo in a probe list is never
silently ignored. A missing section means **disabled**: nothing is collected
until an administrator turns the module on for a device group.

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `false` | `false` (or no section): nothing is sampled or probed, health `disabled` |
| `sample_interval` | `60s` | 15s–5m; how often counters are read |
| `report_interval` | `5m` | 1m–60m and ≥ `sample_interval`; one `experience_sample` per interval |
| `probe_interval` | `5m` | 1m–60m; one probe round, one `experience_probe` |
| `probe_timeout` | `10s` | 1s–30s per target |
| `collect_network` | `true` | Gateway, DNS and Wi-Fi measurements |
| `collect_crashes` | `true` | Crash and hang counts per application name |
| `collect_boot` | `true` | Boot and logon durations |
| `access_proxy` | `127.0.0.1:3128` | Loopback `host:port` of the access module's HTTP proxy, for targets with `via_access` |
| `ca_certificates_pem` | `""` | Extra trust anchors for targets (PEM, ≤ 16 certificates, ≤ 64 KiB); added to the system roots, never replacing them |
| `targets` | `[]` | ≤ 32 probe targets |
| `targets.id` | — | `[a-z0-9][a-z0-9._-]{0,63}`, unique |
| `targets.name` | `""` | ≤ 128 printable characters |
| `targets.url` | — | `https://host[:port]/path[?query]`, rules in section 2 |
| `targets.method` | `GET` | `GET` or `HEAD` |
| `targets.via_access` | `false` | Probe through the access module's proxy |
| `targets.expect_status` | `[]` | ≤ 16 codes 100–599; empty means 200–399 is ok |
| `targets.slow_ms` | 1000 | 50–60000; time to first byte above it is `slow` |
| `targets.max_body_bytes` | 65536 | 0–1048576 |

A policy change that alters the targets runs a probe round at once (there
is no "probe now" command: an administrator who wants a fresh result
republishes the section, which the server does when the console saves it).

## 4. Resource budget

The module must stay well inside 2% CPU and 150 MB (CLAUDE.md rule 6):

- A sample reads a handful of small files or makes a few system calls; it
  does not walk the process table (except once per boot on Linux, for the
  boot duration).
- Crash sources are read once per report interval with a time filter.
- Probes are sequential, one connection at a time, bounded by
  `probe_timeout` and `max_body_bytes`.
- Every loop checks `rt.Budget().Allow()` and skips work when it is false.
- Memory: the aggregate of one interval is a few hundred bytes; the crash
  name table is capped at 64 names per interval.

`TestOverhead` measures the module's own CPU time and heap per sample and
per probe round and fails above a fixed bound; the measured numbers are in
the batch report and the PR.

## 5. Experience score (server)

Each device gets a score from 0 to 100, computed on the server from the
last hour of its data. It is the weighted average of the components below
that have data (a component without data is left out and the weights of
the others are scaled up; the response says which were left out). Each
component is 100 at or better than its "good" value, 0 at or worse than its
"bad" value, and linear in between.

| Component | Weight | Input | Good | Bad |
| --- | --- | --- | --- | --- |
| `cpu` | 10 | average `cpu_avg_pct` over the hour | ≤ 50 % | ≥ 95 % |
| `memory` | 10 | average `mem_avg_pct` | ≤ 70 % | ≥ 95 % |
| `disk` | 10 | the lower of: latest `disk_used_pct` (good ≤ 80 %, bad ≥ 98 %) and average `disk_queue_avg` (good ≤ 1, bad ≥ 8) | | |
| `stability` | 15 | crashes + hangs in the last 24 hours | 0 | ≥ 10 |
| `boot` | 5 | latest `boot_ms` in the last 7 days | ≤ 60 s | ≥ 300 s |
| `battery` | 5 | latest `battery_health_pct` | ≥ 80 % | ≤ 40 % |
| `network` | 20 | average of: gateway RTT (≤ 10 ms, ≥ 200 ms), gateway loss (0 %, ≥ 20 %), DNS time (≤ 50 ms, ≥ 1000 ms; a failed DNS check counts as bad), Wi-Fi signal (≥ 70 %, ≤ 20 %) | | |
| `apps` | 25 | average over probe targets of: success rate (good 100 %, bad ≤ 50 %) × (1 − ½ × share of slow results) | | |

Bands: **good** ≥ 80, **fair** 60–79, **poor** < 60. The API returns every
component's input, sub-score and weight, so a score can always be
explained.

## 6. Server storage and retention

| Table | What | Kept |
| --- | --- | --- |
| `experience_sample` | One row per `experience_sample` (the device's 5-minute aggregate) | 7 days |
| `experience_probe_result` | One row per target per probe round | 7 days |
| `experience_device_hour` | Hourly rollup per device (sums, maxima, counts) | 90 days |
| `experience_probe_hour` | Hourly rollup per device group and target | 90 days |
| `experience_app_hour` | Hourly crash and hang counts per device group and application name | 90 days |
| `experience_alert` | Open and resolved alerts | 180 days after resolution |

All tables have forced row-level security per tenant. Experience events are
**not** written to `security_event`: they are not security telemetry and
never reach detections or hunting. Retention runs daily.

## 7. Fleet views and alerts

Fleet views group devices by **site** (the device group), **network**
(`gateway_subnet`), **application** (crash names and probe targets) and
**OS build**.

Alerts are evaluated every minute per tenant:

- `probe_degraded` (per device group and target): among the devices of the
  group with a result for the target in the last 15 minutes, half or more
  had a failed latest result. Resolved when fewer than half fail, or when
  no device has reported the target for 30 minutes.
- `probe_slow` (same grouping): half or more had a `slow` latest result.
- `score_degraded` (per device group): the average score of the group's
  devices with fresh data is below 60. Resolved at 65 or above.

## 8. Console

Experience section: fleet score and bands, worst devices, score by site,
network and OS build, application crash and probe health over time, the
open alerts, per-device detail (score components, samples, probe results)
and the policy editor (`config:write`, audited, published to a device
group's signed policy).

## 9. Not done in this batch (honest limits)

- Windows battery health and macOS battery, disk queue, boot duration and
  Wi-Fi: not collected (no standard-library way without an Endpoint
  Security or IOKit binding).
- macOS CPU is a load-average approximation.
- Linux boot time ends at the first login service, not at "graphical target
  reached"; there is no Linux logon duration.
- Probes do not render pages or run scripts: they measure the network and
  server path, not browser rendering time.
- No end-user notification or self-help, no network path trace (hop by hop).
- No VM run: Windows and macOS collectors are tested with fixtures and
  cross-compiled; only Linux ran for real (unit tests and local pilot).

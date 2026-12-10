# Linux VM test guide (telemetry and respond)

> **For testers:** the ordered checklist for every OS is now `docs/agent/TESTING.md`. This guide stays as the detailed reference.

For Ubuntu 22.04, Ubuntu 24.04 and RHEL 9, x86_64 or aarch64. It uses
devcp (`agent/securityiq-agent/cmd/devcp/README.md`) as the control plane
on the same VM. **Take a VM snapshot first**, and keep the hypervisor
console open: step 7 (isolation) drops SSH.

What already ran for real in the development sandbox (Linux 6.18, root,
no systemd): netlink process events incl. ENOBUFS and 50 short-lived
processes, inet_diag v4 (IPv6 is disabled there), inotify FIM incl.
renames, unclosed writes and an overflow rescan, isolation between two
network namespaces over veth incl. SOCK_DESTROY of a live connection, and
a 60 s soak (0.77% CPU of 2 cores, 27 MiB RSS). Never run there: DNS from
systemd-resolved, wtmp/btmp/utmp with real logins, IPv6, RHEL, aarch64.
Those are what the VM runs are for.

## 0. Prerequisites

| | Ubuntu 22.04 | Ubuntu 24.04 | RHEL 9 |
| --- | --- | --- | --- |
| nft | `sudo apt install nftables` | same | installed (`dnf install nftables`) |
| Go 1.24 (only to build on the VM) | tarball from go.dev | same | same |
| resolved monitor (DNS events) | no (systemd 249) | yes | no (resolved off by default) |
| failed-logon test client | `ssh` | `ssh` | `ssh` |

Record the kernel and config the results depend on:

```sh
uname -r; systemctl --version | head -1
grep -E 'CONFIG_INET_DIAG_DESTROY|CONFIG_INET_UDP_DIAG|CONFIG_PROC_EVENTS' /boot/config-$(uname -r)
ls -l /var/log/wtmp /var/log/btmp /run/utmp /run/systemd/resolve/io.systemd.Resolve.Monitor
```

## 1. Unit tests on the VM (as root and as a normal user)

```sh
cd ~/src/securityiq/agent/securityiq-agent
export GOTOOLCHAIN=local
go test -race ./internal/sensors/linux/ ./internal/modules/telemetry/ ./internal/modules/respond/ 2>&1 | tee ~/siq-test/unit-user.txt
sudo env PATH=$PATH GOTOOLCHAIN=local go test -race -v ./internal/sensors/linux/ ./internal/modules/telemetry/ ./internal/modules/respond/ 2>&1 | tee ~/siq-test/unit-root.txt
```

**Pass:** both `ok`. As root, these must PASS, not SKIP:
`TestProcessSensorNetlinkSeesSleep`, `TestProcConnectorENOBUFS`,
`TestProcessSensorShortLivedProcesses`, `TestSockDiagMatchesProcNet`,
`TestNetworkSensorSockDiagIPv6Flow` (needs IPv6 on), `TestFIMOverflowRescan`,
`TestFirewallIsolateAndReleaseInNetns`,
`TestIsolationResetsEstablishedConnections`. `TestParseRealWtmp` and
`TestParseRealBtmpAndUtmp` must pass on a VM with logins (they check the
384-byte record layout against the real files, which matters on aarch64).
As a normal user the netlink and isolation tests skip; the process sensor
test in poll mode still passes.

In `unit-root.txt`, `TestIsolationResetsEstablishedConnections` must log
`write: software caused connection abort`. If it logs
`SOCK_DESTROY unsupported`, note it: on that kernel, old connections are
blocked but stall instead of failing at once.

## 2. Build, start devcp, enrol

```sh
mkdir -p ~/siq-test && cd ~/src/securityiq/agent/securityiq-agent
CGO_ENABLED=0 go build -o ~/siq-test/securityiq-agent ./cmd/agent
CGO_ENABLED=0 go build -o ~/siq-test/devcp ./cmd/devcp
cp -R rules ~/siq-test/rules && cp -R cmd/devcp/examples ~/siq-test/examples
cd ~/siq-test && ./devcp serve          # terminal 1; prints the token and the agent command
```

Terminal 2, with the token devcp printed:

```sh
cd ~/siq-test
sudo env SECURITYIQ_ENROLMENT_SECRET=<token> ./securityiq-agent serve \
  --server https://127.0.0.1:8443 --ca "$HOME/siq-test/devcp-state/ca.pem" \
  --state /var/tmp/siq-agent-state
```

Terminal 3: write `~/siq-test/linux-policy.json` and load it.

```json
{
  "telemetry": {
    "enabled": true,
    "event_types": ["process_start", "process_exit", "network_connect", "network_listen",
      "dns_query", "file_create", "file_modify", "file_rename", "file_delete",
      "logon", "logoff"],
    "fim": { "paths": ["/etc/siq-fim-test", "/etc/sudoers"] }
  },
  "respond": { "enforce_blocklist": true, "allow_hosts": ["127.0.0.1"] }
}
```

```sh
sudo mkdir -p /etc/siq-fim-test
./devcp policy first linux-policy.json
./devcp devices
```

**Pass:** the device shows; `telemetry` health is healthy and its mode
reads like `inotify+wtmp+btmp+sock-diag+netlink-proc` (Ubuntu 24.04 adds
`resolved-varlink`).

## 3. Process events

```sh
./devcp events -f -type process_start &      # or a fourth terminal
for i in $(seq 20); do /bin/true; done; sleep 2; kill %1
./devcp events -type process_exit -json | tail -3
```

**Pass:** 20 `process_start` lines for `true`, each with `ppid` = your
shell's pid (`echo $$`) and either a path and SHA-256 or
`raw_event.enrichment` = partial. Matching `process_exit` events.

Exec storm (ENOBUFS): `for i in $(seq 20000); do /bin/true; done`. The
agent must stay up. If health turns degraded with `ENOBUFS`, it must turn
healthy again about 5 minutes later.

## 4. Network events (v4 and v6)

```sh
python3 -m http.server 8099 --bind :: &          # listens v4 and v6
curl -s -o /dev/null http://127.0.0.1:8099/ ; curl -s -o /dev/null 'http://[::1]:8099/'
curl -s -o /dev/null https://example.com/ ; curl -6 -s -o /dev/null https://example.com/   # second one needs IPv6
sleep 12; kill %1
./devcp events -type network_listen | grep 8099
./devcp events -type network_connect -json | tail -5
```

**Pass:** a `network_listen` for port 8099 owned by `python3`; outbound
`network_connect` to example.com port 443 (v4, and v6 where the VM has
IPv6) with `process_name` `curl` and `raw_event.sensor` = `sock_diag`.
Loopback flows are not reported by default. Connections that open and
close within 10 s may be missing: that is the documented limitation.

## 5. DNS (Ubuntu 24.04 only)

```sh
resolvectl query example.org; getent hosts siq-test.invalid
./devcp events -type dns_query -json | tail -2
```

**Pass (24.04):** `dns_query` for `example.org` with `query_results` and
one for `siq-test.invalid` with `rcode` 3. **Pass (22.04, RHEL 9):** no
`dns_query` events, telemetry still healthy, and the agent's health detail
for DNS says the resolved monitor is not present.

## 6. Logon, logoff, failed logon

From another machine (or `ssh localhost`):

```sh
ssh testuser@<vm>          # log in, then exit
ssh nosuchuser@<vm>        # type a wrong password 3 times
./devcp events -type logon -json | tail -4
./devcp events -type logoff | tail -1
```

**Pass:** a `logon` for `testuser` with `logon_type` remote, the client IP
in `network.source_ip`, `raw_event.outcome` = success; a `logoff` for the
same tty; one `logon` per failed attempt with `outcome` = failure,
severity low, `sensor` = btmp, user `nosuchuser`. Then `sudo -k; sudo -v`
with a wrong password: **no** event (documented: journal not read).

## 7. File events

```sh
cd /etc/siq-fim-test
sudo sh -c 'echo a > f1'; sudo mv f1 f2; sudo mkdir d; sudo mv d d2; sudo sh -c 'echo b > d2/x'
sudo rm f2; sudo mv d2/x /tmp/x-out; sudo mv /tmp/x-out ./back
sudo sh -c 'exec 3>>log; echo line >&3; sleep 5'      # write without close
sudo visudo -c && sudo cp /etc/sudoers /tmp/s && sudo cp /tmp/s /etc/sudoers
./devcp events -json | grep -E 'file_(create|modify|rename|delete)' | tail -15
```

**Pass:** `file_create` f1, one `file_rename` f1→f2 (no delete for f1),
`file_rename` d→d2, `file_modify` for `d2/x` (new name), `file_delete` f2,
`file_delete` `d2/x` (moved out), `file_create` `back` (moved in),
`file_modify` `log` before the 5 s sleep ends, `file_modify` sudoers.

Overflow: `sudo sysctl fs.inotify.max_queued_events` (note the value), then
`sudo sysctl -w fs.inotify.max_queued_events=64`, restart the agent, run
`for i in $(seq 500); do sudo touch /etc/siq-fim-test/n$i; done`, and set
the old value back. **Pass:** health shows `inotify queue overflowed`,
events with `raw_event.trigger` = `overflow_rescan` appear, and all 500
files are reported once each.

## 8. Isolation (hypervisor console only)

From the console, as root, open a long-lived outside connection first:

```sh
python3 - <<'EOF' &
import socket, time
s = socket.create_connection(("example.com", 80))
while True:
    try:
        s.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"); s.recv(4096); print("c2 alive", flush=True)
    except Exception as e:
        print("c2 dead:", e, flush=True); break
    time.sleep(2)
EOF
cd ~/siq-test && ./devcp send first ISOLATE_ENDPOINT
nft list table inet securityiq_isolation
curl -m 5 -s https://example.com/ ; echo "curl exit $?"
getent hosts example.net; echo "dns exit $?"
```

**Pass:**

- `SUCCEEDED`; `./devcp devices` shows `ISOLATED true` and LAST SEEN keeps
  updating.
- The python loop prints `c2 dead: [Errno 103] Software caused connection
  abort` within 2 s (or, without CONFIG_INET_DIAG_DESTROY, stops printing
  `c2 alive`).
- `curl` fails. DNS works only through the configured resolvers: the
  `dns_v4`/`dns_v6` sets in the listing hold exactly the `nameserver`
  lines of `/etc/resolv.conf` and `/run/systemd/resolve/resolv.conf`
  (not 127.0.0.53).
- IPv6: `curl -6 -m 5 https://example.com/` fails too.

Reboot the VM: the table is back once the agent service runs
(`nft list tables`). Then:

```sh
./devcp send first RELEASE_ISOLATION
nft list tables; curl -m 5 -s -o /dev/null -w '%{http_code}\n' https://example.com/
```

**Pass:** `SUCCEEDED`, no `securityiq_isolation` table, curl prints 200.
Other tables (`ufw`, `firewalld`) are untouched before and after:
compare `nft list tables` with the list taken before step 8.

## 9. CPU and memory (30 minutes)

```sh
n=$(nproc); pid=$(pgrep -f 'securityiq-agent serve' | head -1); echo "time,cpu_percent,rss_mb" > ~/siq-test/agent-usage.csv
prev=$(awk '{print $14+$15}' /proc/$pid/stat); hz=$(getconf CLK_TCK)
for i in $(seq 180); do sleep 10; cur=$(awk '{print $14+$15}' /proc/$pid/stat); \
  rss=$(awk '/VmRSS/{print $2}' /proc/$pid/status); \
  echo "$(date +%T),$(echo "($cur-$prev)/$hz/10/$n*100" | bc -l | xargs printf '%.2f'),$((rss/1024))" >> ~/siq-test/agent-usage.csv; prev=$cur; done
awk -F, 'NR>1{c+=$2; if($3>m)m=$3; n++} END{printf "avg cpu %.2f%%, max rss %d MB\n", c/n, m}' ~/siq-test/agent-usage.csv
```

Run normal work meanwhile (a package update, a build). **Pass:** average
CPU below 2% of the machine, max RSS below 150 MB. Attach the CSV, the two
unit-test logs and the outputs above to the PR.

## Known limitations to confirm, not fix

- No eBPF or kernel module (rule 5): no per-connection pid for flows
  shorter than the poll interval, no DNS without systemd-resolved.
- su/sudo/polkit failures are not reported (journal not read).
- Isolation is not in force between boot and the agent service start.
- FIM covers `fim.paths` only, local filesystems only, 8192 watches.

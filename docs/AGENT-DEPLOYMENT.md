# Deploying the SecurityIQ Endpoint Agent

How the agent is packaged, installed, enrolled, run as a service and updated
on Windows, macOS and Linux, and how to check the resulting scores.

The agent (`securityiq-agent serve`) replaces the Wazuh, osquery/Fleet,
Velociraptor, ClamAV and NetBird/OpenZiti agents and AWX patch playbooks on
Quest Global internal assets. It acts on a device only through signed,
verified commands from the control plane (`docs/agent/WIRE.md`).

> **Status (9 Dec 2026).** Packages build locally (.deb) and in CI (.rpm,
> MSI, .pkg). Nothing has been installed on a real Windows host or Mac yet.
> Two pieces wait for the core lane: the Windows service entry point
> (`docs/agent/proposals/release-windows-service.md`; until then the
> Windows service cannot start) and the `join` / `apply-update` commands
> (`release-apply-update.md`; until then installers enrol through a
> short-lived `serve`, and staged updates are not applied).

---

## 0. Before you touch a device

The control plane must be reachable **from the device** over HTTPS:

```bash
curl https://securityiq.corp.example/health
```

You need a **one-time enrolment token** per device, created in the console or
with `POST /api/v1/agent-control/admin/enrolment-tokens`. A token is burned
by the first successful enrolment. Multi-use tokens for MDM scopes are
proposed in `docs/agent/proposals/release-fleet-enrolment-tokens.md`.

You also need the **control plane's CA certificate** as a PEM file,
`ca.pem`. It is **required** (review SR-05): the agent refuses to start
without a pinned CA, never uses the operating system's roots, and accepts
only `https://` server URLs. Every installer fails, with a message saying
so, when no `ca.pem` is provided; there is no waiver. How to stage it with
Intune, GPO and Jamf: `packaging/README.md`, section "Stage the CA pin".

**Never put the token on a command line.** The agent records process command
lines (posture, telemetry), so a token in the arguments of any running
process (including `sudo env TOKEN=… cmd`, where `sudo` stays the parent)
reaches the agent's spool. Every installer here takes the token from a file
or from the environment, and passes it on only in the environment of the one
agent process that enrols.

---

## 1. Build

Release builds come from `.github/workflows/agent-release.yml`: push a tag
`agent-vX.Y.Z` and download the `securityiq-agent-X.Y.Z` workflow artefact:

| Artefact | Built with | Signed when the secret exists |
|---|---|---|
| `securityiq-agent-{windows,darwin,linux}-{amd64,arm64}` | `go build -trimpath -ldflags "-X …AgentVersion=X.Y.Z"` | Authenticode (Windows), Developer ID + hardened runtime (macOS) |
| `securityiq-agent_X.Y.Z_{amd64,arm64}.deb` | `packaging/linux/build-packages.sh` (dpkg-deb) | — |
| `securityiq-agent-X.Y.Z-1.{x86_64,aarch64}.rpm` | same script, `rpmbuild` in a Fedora container | — |
| `securityiq-agent-X.Y.Z-{x64,arm64}.msi` | `packaging/windows/build-msi.ps1` (WiX v4) | Authenticode |
| `securityiq-agent-X.Y.Z.pkg` (universal) | `packaging/macos/build-pkg.sh` | Developer ID Installer + notarisation |
| `SHA256SUMS` | — | — |

**Version convention:** the artefact version the control plane announces for
self-update must equal the `AgentVersion` stamped into the binary;
`apply-update` refuses a binary whose `securityiq-agent version` disagrees.

Locally: `./scripts/build-agent.sh` (binaries in `dist/agent/`, Docker or
`USE_LOCAL_GO=1`), then for example

```bash
packaging/linux/build-packages.sh --version 1.2.3 --arch amd64 \
  --binary dist/agent/securityiq-agent-linux-amd64 --out /tmp/pkgs
```

Packages never go into the repository (`packaging/.gitignore`).

---

## 2. Install and enrol

### Linux (.deb / .rpm)

```bash
read -rs SECURITYIQ_ENROLMENT_SECRET && export SECURITYIQ_ENROLMENT_SECRET
sudo --preserve-env=SECURITYIQ_ENROLMENT_SECRET SECURITYIQ_SERVER=https://securityiq.corp.example \
     SECURITYIQ_CA_FILE=/path/ca.pem \
     apt-get install ./securityiq-agent_1.2.3_amd64.deb        # or: dnf install ./securityiq-agent-1.2.3-1.x86_64.rpm
```

With configuration management, put the token in a root-only file and set
`SECURITYIQ_ENROLMENT_SECRET_FILE=/path` instead. The CA pin is required:
`SECURITYIQ_CA_FILE=/path/ca.pem`, or `/etc/securityiq/ca.pem` (root, 0644)
staged before the install, or `ca.pem` next to the tarball's `install.sh`.
Without one the install fails ("no CA pin"). The unit always runs
`securityiq-agent serve --ca /etc/securityiq/ca.pem`.

The postinst (`/usr/libexec/securityiq-agent/package-hooks`) creates
`/etc/securityiq/agent.env` (no secrets) and `/var/lib/securityiq` (0700),
enables the units and runs `securityiq-enrol`, which enrols once and starts
`securityiq-agent.service`. Without a token the package installs, prints how
to enrol, and the service **stays stopped** (`ConditionPathExists` on the
credentials) until

```bash
read -rs SECURITYIQ_ENROLMENT_SECRET && export SECURITYIQ_ENROLMENT_SECRET
sudo --preserve-env=SECURITYIQ_ENROLMENT_SECRET \
     /usr/libexec/securityiq-agent/securityiq-enrol --server https://securityiq.corp.example
```

A failed enrolment (token, network) does not fail the package transaction; check
`/var/lib/securityiq/enrol.log`. `apt-get purge` deletes the device identity
and state; `remove` keeps them.

| Path | What |
|---|---|
| `/usr/bin/securityiq-agent` | the agent |
| `/usr/libexec/securityiq-agent/{securityiq-enrol,apply-update,package-hooks}` | helpers |
| `/usr/lib/systemd/system/securityiq-agent{,-update}.service`, `-update.{path,timer}` | units |
| `/etc/securityiq/agent.env` | `SECURITYIQ_SERVER`, `SECURITYIQ_STATE_DIR`, `SECURITYIQ_RULES` |
| `/etc/securityiq/ca.pem` | the control plane's CA (required; root, 0644) |
| `/var/lib/securityiq/` | identity, credentials, spool, quarantine, staged artefacts |
| `/usr/share/securityiq-agent/` | baseline rules, env template, `systemd/patch-override.conf` |

### Linux service hardening

`securityiq-agent.service` runs as root with a **bounding set of six
capabilities**, each tied to a sensor or responder:

| Capability | Needed by |
|---|---|
| `CAP_NET_ADMIN` | netlink proc connector (process events; without it telemetry polls `/proc` and misses short-lived processes); nftables isolation; `nft list ruleset` in posture |
| `CAP_KILL` | `TERMINATE_PROCESS` / `BLOCK_PROCESS` on other users' processes |
| `CAP_SYS_PTRACE` | reading `/proc/<pid>/exe` and `/proc/<pid>/fd` of other users (exe hashes, socket → pid, `ss -p`); the `ptrace` syscall itself is filtered |
| `CAP_DAC_READ_SEARCH` | FIM hashing, scans, wtmp and posture reads of root-only files |
| `CAP_DAC_OVERRIDE`, `CAP_FOWNER` | `QUARANTINE_FILE` / `RESTORE_FILE` moving a file out of (and back into) another user's directory |

Plus `NoNewPrivileges`, `ProtectSystem=strict` (writable: the state
directory, and `/home /root /tmp /var/tmp /dev/shm /srv /opt` for quarantine
only), kernel tunables/modules/logs/cgroups/clock protection, `AF_UNIX
AF_INET AF_INET6 AF_NETLINK` only, `@system-service` minus debug, mount,
module, reboot, swap and raw-I/O syscalls, `MemoryDenyWriteExecute`, and
hard ceilings above the 2% / 150 MB budget (`CPUQuota=25%`, `MemoryMax=300M`;
past them the kernel throttles or kills and `Restart=always` restarts).
`PrivateTmp` is off on purpose: FIM and quarantine must see the real `/tmp`.
`systemd-analyze security` rates the unit 3.4 (OK).

**Patching through the agent** (`INSTALL_PATCHES`) needs a package manager
that writes `/usr` and runs maintainer scripts with any capability. That
is opt-in per host:

```bash
sudo install -D -m 0644 /usr/share/securityiq-agent/systemd/patch-override.conf \
     /etc/systemd/system/securityiq-agent.service.d/patch.conf
sudo systemctl daemon-reload && sudo systemctl restart securityiq-agent
```

Without it a patch command fails cleanly (read-only file system) and is
reported as failed.

### Windows (MSI)

As SYSTEM (Intune, GPO, SCCM) or from an elevated prompt:

```powershell
msiexec /i securityiq-agent-1.2.3-x64.msi /qn SERVER_URL=https://securityiq.corp.example CA_FILE=C:\path\ca.pem ENROLMENT_TOKEN_FILE=C:\Windows\Temp\siq.token
```

`CA_FILE` is required unless `ca.pem` sits in the same folder as the `.msi`
(or, on an upgrade, an earlier install left one). Without it the MSI stops
before installing anything, with "No CA pin" in its log.

The MSI takes the **path** of a token file, never the token (msiexec command
lines are visible, and properties land in verbose logs). It installs
`C:\Program Files\SecurityIQ\` and the `SecurityIQAgent` service
(LocalSystem, automatic, restart after 10 s / 30 s / 60 s, also on error
exits, command line `serve --config …\config.json --ca …\ca.pem`), then runs `install-agent.ps1 -SkipInstall`, which

- copies the CA to `C:\ProgramData\SecurityIQ\ca.pem`, writes
  `C:\ProgramData\SecurityIQ\config.json` and restricts
  `C:\ProgramData\SecurityIQ` to **SYSTEM and Administrators** (inheritance
  removed, owner Administrators);
- registers the `\SecurityIQ\Agent Update` scheduled task (SYSTEM, at start-up
  and every 30 minutes);
- enrols once and starts the service. Without `ENROLMENT_TOKEN_FILE` the
  service stays stopped until `install-agent.ps1 -TokenFile …` runs.

Without the MSI (pilots, development), from an elevated prompt:

```powershell
.\scripts\install-agent.ps1 -Server https://securityiq.corp.example -CaFile .\ca.pem -TokenFile C:\Windows\Temp\siq.token -RequireSignature
```

It checks the binary's Authenticode signature (`-ExpectedSigner` pins a
subject or thumbprint; unsigned binaries are refused with
`-RequireSignature`, warned about otherwise), installs, registers the service
with `sc.exe` using fixed arguments (`create`/`config`, `failure`,
`failureflag 1`) and continues as above. `-Uninstall [-PurgeState]` removes
it. PowerShell 5.1 compatible.

### macOS (.pkg)

```bash
cp ca.pem "$(dirname securityiq-agent-1.2.3.pkg)/"     # the CA pin, next to the .pkg (required)
sudo installer -pkg securityiq-agent-1.2.3.pkg -target /
read -rs SECURITYIQ_ENROLMENT_SECRET && export SECURITYIQ_ENROLMENT_SECRET
sudo --preserve-env=SECURITYIQ_ENROLMENT_SECRET \
     /Library/SecurityIQ/libexec/securityiq-enrol --server https://securityiq.corp.example
```

A `.pkg` script receives no deployment parameters, so the package only
installs: `/Library/SecurityIQ/{bin,libexec,share,etc}`, state in
`/Library/Application Support/SecurityIQ` (root:wheel, 0700), logs in
`/Library/Logs/SecurityIQ`, and two LaunchDaemons. Its preinstall refuses to
install without a CA pin: `ca.pem` next to the `.pkg`, or
`/Library/SecurityIQ/etc/ca.pem` staged by the MDM first.
`com.securityiq.agent` runs `serve --config … --ca /Library/SecurityIQ/etc/ca.pem` and is kept alive
only once `controlplane.json` exists (`KeepAlive`/`PathState`), the launchd
equivalent of the systemd condition. `com.securityiq.agent.updater` applies
staged updates. The postinstall retires a v1 `dev.securityiq.agent` daemon.

**Notarisation.** Fleet Macs need the binary signed with a Developer ID
Application certificate and hardened runtime, the `.pkg` signed with a
Developer ID Installer certificate, and the `.pkg` notarised and stapled;
otherwise Gatekeeper blocks it outside MDM and Apple Silicon kills unsigned
arm64 code. `build-pkg.sh` does all three when `APPLE_SIGNING_IDENTITY`,
`APPLE_INSTALLER_IDENTITY` and `APPLE_NOTARY_KEY_PATH`/`_ID`/`_ISSUER` are set
(CI secrets `APPLE_*`); without them it ad-hoc signs, for lab Macs only.
Self-update artefacts for macOS must be the **signed** binaries from the
release workflow.

**Endpoint Security, later.** Process/file telemetry on macOS needs Apple's
`com.apple.developer.endpoint-security.client` entitlement (requested by the
macOS lane). Once granted, the agent has to ship as a **system extension**
inside an app bundle (`/Applications/SecurityIQ.app/Contents/Library/SystemExtensions/`)
with a provisioning profile carrying the entitlement, activated through
`OSSystemExtensionRequest`; MDMs must deploy a System Extension policy
(team ID + bundle ID) and a PPPC/TCC profile granting Full Disk Access, or
users get prompts. The `.pkg` will then install the app bundle instead of a
bare binary in `/Library/SecurityIQ/bin`, and the LaunchDaemon becomes the
extension's host. The packaging layout keeps the state directory and enrol
helper unchanged so that move does not touch enrolled devices.

### Fleet deployment

| Platform | Wrapper (`scripts/deploy/`) |
|---|---|
| Windows | `gpo/` (per-computer token files) or `intune/` (Win32 app around the MSI) |
| macOS | `jamf/` (pkg + `enrol-agent.sh`) or `intune/macos-platform-script.sh` |
| Linux | config management installing the .deb/.rpm with the token file in the environment |

Roll out in **waves** (pilot 25–50 → ~200 → the rest). See
`scripts/deploy/README.md` for token handling per MDM.

---

## 3. What happens at enrolment and on start

```
1. securityiq-enrol / install-agent.ps1 runs the agent once with the token
   in its environment (`join` when the agent has it; otherwise `serve`,
   stopped as soon as credentials appear)
2. the agent generates its Ed25519 device key (sealed with DPAPI on Windows),
   derives the device id, sends a CSR + token to POST agent-control/enrol
     → the token is burned; the agent stores its client certificate and
       the tenant's command public key in <state>/controlplane.json
3. the service starts `serve`: modules start, the session long-poll begins,
   telemetry and posture flow over mTLS
```

The device id is derived from the key, so a renamed device keeps one
identity; wiping the state directory makes it a new device.

---

## 4. Self-update (staged binary apply)

The control plane announces a new agent binary with an `UpdateNotice`. The
running agent downloads it, checks its SHA-256 and the command-key signature,
and stages it:

```
<state>/artifacts/ARTIFACT_KIND_AGENT_BINARY/<version>       the binary
<state>/artifacts/ARTIFACT_KIND_AGENT_BINARY/<version>.sig   Ed25519 signature
<state>/artifacts/ARTIFACT_KIND_AGENT_BINARY/current         copy of the newest
```

and reports `downloaded`. The agent cannot replace itself while its service
runs, so a separate job applies it:

| Platform | Trigger | Runs |
|---|---|---|
| Linux | `securityiq-agent-update.path` (on staging) + `.timer` (boot + 6 h) | `securityiq-agent-update.service` → `/usr/libexec/securityiq-agent/apply-update` (the only unit allowed to write `/usr/bin`) |
| macOS | `com.securityiq.agent.updater` (`WatchPaths` + every 6 h) | `/Library/SecurityIQ/libexec/apply-update` |
| Windows | `\SecurityIQ\Agent Update` task (start-up + 30 min) | `apply-update.ps1` (also requires the staged binary to carry the installed binary's Authenticode signer) |

All three call `securityiq-agent apply-update`
(`docs/agent/proposals/release-apply-update.md`), which:

1. takes a lock and **verifies again**: the bytes of `current` must equal a
   `<version>` file whose `.sig` verifies with the command key stored at
   enrolment;
2. does nothing if that SHA-256 is already installed or was rolled back
   before;
3. writes the verified bytes next to the installed binary and requires
   `<new> version` to report `<version>`;
4. stops the service, renames installed → `.previous` and new → installed
   (atomic renames in one directory);
5. starts the service and waits (default 5 min) for `<state>/health.json`
   written by the **new** version after a successful control-plane session;
6. otherwise stops it, keeps the bad build as `.failed`, restores
   `.previous`, starts it, and records the SHA-256 in
   `<state>/update/rejected` so the same build is never retried
   automatically.

Until the core lane lands `apply-update`, the wrappers log "no apply-update
command" and leave the staged binary alone; agents are upgraded with the
packages. A package upgrade always wins: it replaces the binary and restarts
the service.

---

## 5. Checking the scores

### From the laptop itself

```bash
# Linux (packaged): the agent reads its configuration from agent.env
sudo sh -c 'set -a; . /etc/securityiq/agent.env; exec securityiq-agent status'
# macOS
sudo /Library/SecurityIQ/bin/securityiq-agent status --config /Library/SecurityIQ/etc/config.json
# Windows (elevated)
& "C:\Program Files\SecurityIQ\securityiq-agent.exe" status --config C:\ProgramData\SecurityIQ\config.json
```

Real output from a first run:

```
device     DEV-8E9925DE2E6E7ABC (Admins-MacBook-Pro.local, darwin)
queued     0 report(s) awaiting delivery

IDENTITY CONFIDENCE   73.25  PROVISIONAL
  Partial evidence. Proceed with caution; seek more data.

  COMPONENT                     SCORE   WEIGHT   WEIGHTED
  Completeness                     50     0.20      10.00
  Freshness                       100     0.20      20.00
  Source Authority                100     0.25      25.00
  Cross-Source Consistency         60     0.20      12.00
  Verification Strength            55     0.15       8.25
  base score                                        75.25
  -2.0  Device is not enrolled in MDM; management authority cannot be confirmed
  FINAL                                             73.25

AUTOMATION
  may automate      false
  may auto-contain  false
  Identity confidence is PROVISIONAL; no automated action against this entity.

CONTROL COMPLIANCE
  5 pass · 4 fail · 0 error · 2 not-applicable  (4 actionable failure(s))

  FAILING CONTROLS
    EP-EDR-003       critical  A healthy EDR agent is present
    EP-ENC-001       critical  System drive is encrypted
    EP-LOCK-006      medium    Screen lock requires a password within 5 minutes
    EP-MDM-007       high      Device is enrolled in MDM
```

The request is **signed with the device key**, and the endpoint serves only
that device's record. An unsigned or wrongly-signed request gets `403`:

```
no signature   -> 403
bad signature  -> 403
unknown device -> 404
```

Add `--json` for machine-readable output.

### Locally, without a server

```bash
securityiq-agent collect                    # raw facts, no rules, no network
securityiq-agent validate --rules /usr/share/securityiq-agent/rules/baseline.json   # local pass/fail
securityiq-agent tables                     # what this platform can collect
```

### In the console

**Endpoints → click the device.** Same numbers, plus telemetry quality and the
full rule history. **Compliance** shows the fleet rollup per rule.

### Via the API

```bash
curl -s "$API/api/v1/endpoints/$DEVICE_ID" -H "Authorization: Bearer $TOKEN"
```

---

## 6. Reading the score

Identity confidence answers **"how sure are we this device is what it claims to
be?"** — it is *not* a security grade. A device can be perfectly secure and
still score low because the evidence is thin.

| Band | Score | What it permits |
|---|---|---|
| TRUSTED | 90–100 | Automated containment permitted |
| HIGH | 75–89 | Automation permitted; containment needs approval |
| PROVISIONAL | 50–74 | **No automated action** |
| WEAK | 25–49 | No automated action |
| UNRESOLVED | 0–24 | No automated action |

**Why a fresh laptop lands around 73:**

- **Cross-source consistency is capped at 60** with one source. A single source
  cannot corroborate itself — the claim is unchallenged, not confirmed. Adding
  the Wazuh or Intune connector is what lifts this.
- **Verification strength is 55** for a software-held key. A TPM 2.0 or Secure
  Enclave key scores 95, because it cannot be cloned onto another machine.
- **Completeness is 50** because owner, business unit and network zone come
  from enrichment sources not yet connected.

So a PROVISIONAL score on day one is the system being honest about how much it
knows, not a fault. It rises as sources are connected.

**Rule states are four, not two.** `pass` / `fail` / `error` / `not_applicable`.
An agent that could not *read* BitLocker reports `error` — it has not proven
non-compliance. Compliance rate excludes `error` and `not_applicable` entirely.

---

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Linux: service `inactive (dead)`, "start condition failed" | Not enrolled | Run `securityiq-enrol` with a token (section 2) |
| `enrolment refused` / "The enrolment token was not accepted." | Token used, expired, revoked or for another tenant | Issue a fresh token |
| Windows: error 1053 starting `SecurityIQAgent` | Agent build without the service entry point | Needs `release-windows-service.md` in the agent |
| Windows: service starts and stops at once | Not enrolled, or config/CA problem | `C:\ProgramData\SecurityIQ\logs\agent.log`, `enrol.log` |
| Install fails with "no CA pin" / agent says "a pinned control-plane CA is required" | No `ca.pem` given | Stage the control plane's CA (`packaging/README.md`) and install again |
| Agent refuses to start: "unsafe state directory" | Someone other than root/SYSTEM/Administrators owns or can write the state directory, a parent, or an entry in it (or a link is inside) | Reinstall the package: it moves the untrusted directory aside; the device then enrols again |
| `killed` / exit 137 on macOS | Unsigned arm64 binary | Use the signed release `.pkg` |
| `Device key mismatch` | Device id already enrolled with another key (state wiped) | Retire the old `device_agent` row, or restore the state directory |
| Patch commands fail with "read-only file system" (Linux) | Hardened unit | Enable `patch-override.conf` on hosts that patch through the agent |
| Update staged but not applied | No `apply-update` yet, or rolled back | `journalctl -u securityiq-agent-update`, `/Library/Logs/SecurityIQ/apply-update.log`, `C:\ProgramData\SecurityIQ\logs\apply-update.log`; `<state>/update/rejected` |
| Device silent in console | Agent stopped | `systemctl status securityiq-agent` · `launchctl print system/com.securityiq.agent` · `Get-Service SecurityIQAgent` |

---

## 8. Known limitations

- **Not yet run on real Windows or macOS hosts.** CI builds and installs the
  MSI on `windows-latest` and builds the `.pkg` on `macos-latest`.
- **Single-use tokens vs MDM scopes** (section 0).
- **Assume a local admin can stop the agent.** There is no OS-enforced
  anti-tamper (that needs Windows PPL/ELAM or an Apple system extension).
  The defence is detection: a missed heartbeat marks the device silent.
- **Linux package files changed by self-update.** `apply-update` replaces
  `/usr/bin/securityiq-agent` outside the package manager, so `debsums` /
  `rpm -V` report it as modified until the next package upgrade.

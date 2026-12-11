# SecurityIQ endpoint agent: installing, upgrading and removing it

This guide is for IT administrators. It covers Windows, macOS and Linux.

The agent is one program, `securityiq-agent`. It runs as a system service,
and it talks only to your SecurityIQ server over mutual TLS. To start, each
device needs three things:

- the **server URL**, for example `https://securityiq.corp.example`
  (`https://` only: the agent refuses anything else)
- the **server's CA certificate** as a PEM file, `ca.pem` (see 1a)
- an **enrolment token** from the SecurityIQ console

## 1. Get an enrolment token

Create a **fleet token** for each rollout wave (console, or
`POST /api/v1/agent-control/admin/enrolment-tokens`):

- `max_devices`: about the size of the wave
- expiry: as short as the wave allows (the default is 30 days, the maximum 90)
- `device_group`: optional

One fleet token enrols many devices, so the same value can go into an Intune
app, a GPO or a Jamf policy. If a token leaks, revoke it in the console.
Revoking stops new enrolments. Devices that already enrolled keep working.
The console lists every device that used the token.

The token is used **once per device**, at install time. After that the
device has its own key and certificate in its state folder, and the token is
not stored anywhere on the device.

Handle the token like a password:

- Prefer a file or a root-only env file over a command line. Command lines
  are visible to other processes while they run. The agent masks values
  named `*TOKEN*`, `*SECRET*` and similar in the command lines it records,
  but other tools may not.
- Never put it in a script you commit, a wiki page or a ticket.

## 1a. Stage the CA pin (`ca.pem`)

The agent trusts **only** the CA in `ca.pem` for its server, never the
operating system's certificate store, and refuses to start without it
(security review SR-05). There is no option to skip this. Every installer
**fails with a "no CA pin" message** when it cannot find a `ca.pem`, before
it changes anything where it can.

Export the CA that signed your SecurityIQ server's TLS certificate as PEM
(the text starts with `-----BEGIN CERTIFICATE-----`) and name it `ca.pem`.
It is public, not a secret. Then, per tool:

| Tool | How to stage `ca.pem` |
| --- | --- |
| Intune (Windows, Win32 app) | Put `ca.pem` in the source folder next to the MSI before wrapping it (`scripts/deploy/intune/package.ps1` refuses to build without it); `install.ps1` passes it as `CA_FILE`. |
| GPO (Windows, startup script) | Put `ca.pem` in the SYSVOL folder next to the MSI and `deploy-securityiq-agent.ps1`, which passes it as `CA_FILE` and stops without it. |
| Jamf Pro (macOS) | Add `scripts/deploy/jamf/stage-ca.sh` to the Policy with priority **Before**, Parameter 4 = `base64 -i ca.pem`; it writes `/Library/SecurityIQ/etc/ca.pem` before the `.pkg` installs. |

Elsewhere: Windows by hand, `CA_FILE=C:\path\ca.pem` or `ca.pem` next to the
`.msi`; macOS, `ca.pem` next to the `.pkg` (the Intune macOS script does this)
or `/Library/SecurityIQ/etc/ca.pem` staged first; Linux,
`SECURITYIQ_CA_FILE=/path/ca.pem`, `SECURITYIQ_CA_FILE` in `enrol.env`,
`/etc/securityiq/ca.pem` staged first, or `ca.pem` next to the tarball's
`install.sh`.

Where it ends up, and what the service passes with `--ca`:

| OS | Path | Owner, mode |
| --- | --- | --- |
| Windows | `C:\ProgramData\SecurityIQ\ca.pem` | Administrators, SYSTEM + Administrators only |
| macOS | `/Library/SecurityIQ/etc/ca.pem` | root:wheel, 0644 |
| Linux | `/etc/securityiq/ca.pem` | root:root, 0644 |

To change the CA later, replace that file and restart the service.

## 1b. State folder: what the agent checks at start-up

`serve`, `join` and `apply-update` refuse to start when the state folder
could have been changed by anyone but the administrators (review SR-06).
The installers create exactly what that check accepts:

| OS | State folder | Created as | The agent also requires |
| --- | --- | --- | --- |
| Windows | `C:\ProgramData\SecurityIQ` | owner Administrators; protected DACL, full control for SYSTEM and Administrators only; every entry owned by Administrators | the folder and each entry directly in it owned by SYSTEM or Administrators; no one else may write |
| macOS | `/Library/Application Support/SecurityIQ` | root:wheel, 0700 | every parent owned by root and not writable by group or others; every entry owned by root; no symbolic link inside |
| Linux | `/var/lib/securityiq` | root:root, 0700 | the same as macOS |

The installers move a folder that fails this aside (`*.untrusted-<UTC time>`)
and create a clean one, so the device enrols again. Never create, copy or
link files in these folders by hand.

## 2. Packages

| OS | File | Built where |
| --- | --- | --- |
| Windows x64 / ARM64 | `securityiq-agent-<ver>-x64.msi`, `-arm64.msi` | Windows CI runner (WiX v4) |
| macOS (Intel + Apple silicon) | `securityiq-agent-<ver>.pkg` | macOS CI runner |
| Debian, Ubuntu | `securityiq-agent_<ver>_amd64.deb`, `_arm64.deb` | Linux (CI or `scripts/package-linux.sh`) |
| RHEL, Fedora, SUSE | `securityiq-agent-<ver>-1.x86_64.rpm`, `.aarch64.rpm` | Fedora container in CI |
| Any Linux with systemd | `securityiq-agent_<ver>_linux_amd64.tar.gz`, `_arm64` | Linux (CI or `scripts/package-linux.sh`) |

Release builds come from `.github/workflows/agent-release.yml` with a
`SHA256SUMS` file (and `SHA256SUMS.asc` when the team GPG key is
configured). Check the checksum before you deploy. Production builds must be
signed: Authenticode for Windows (internal AD CS certificate), the team GPG
key for the Linux repositories and `.rpm` files (`repo-apt`, `repo-yum`
artefacts), Developer ID plus notarisation for macOS (on hold). Unsigned
builds are for pilots only. Quest Global's internal rollout (certificates,
GPO/Intune, repositories, pilot) is in `docs/agent/DEPLOY-INTERNAL.md`;
the signing scripts are in `scripts/sign/`.

## 3. Windows

**Install path:** `C:\Program Files\SecurityIQ`.
**State and logs:** `C:\ProgramData\SecurityIQ`. Only SYSTEM and
Administrators can open this folder. Any user may create folders in
`C:\ProgramData`, so the installer never trusts an existing
`SecurityIQ` folder blindly (review SR-06): unless everything in it is owned
by SYSTEM, Administrators or TrustedInstaller, holds no link or junction and
grants write access to nobody else, it is renamed aside to
`SecurityIQ.untrusted-<UTC timestamp>` (kept for review, never deleted) and
created again. The whole tree then gets owner Administrators and a protected
DACL for SYSTEM and Administrators only. A device whose state was moved aside
must enrol again. Linux (`/etc/securityiq`, `/var/lib/securityiq`) and macOS
do the same with `secure-dir`.
**Service:** `SecurityIQAgent` ("SecurityIQ Endpoint Agent"). It runs as
LocalSystem, starts automatically and restarts on failure.

### MSI properties

| Property | Meaning |
| --- | --- |
| `SERVER_URL` | Server URL (https). Required on the first install. |
| `ENROLMENT_TOKEN` | Fleet token. Hidden (`MsiHiddenProperties`): not written to the log, and never put on a child process's command line: the MSI stages it in the SYSTEM-only state folder and deletes it after enrolment. It is on msiexec's own command line if you pass it there. |
| `ENROLMENT_TOKEN_FILE` | Path to a file that holds the token. Use this instead of `ENROLMENT_TOKEN` where you can. A local file must be owned by SYSTEM or Administrators and writable by nobody else, and is deleted after a successful enrolment; a UNC path (SYSVOL) is only read. |
| `CA_FILE` | PEM file pinning the server's CA. **Required** (review SR-05) unless `ca.pem` is in the same folder as the `.msi`, or an earlier install left one (upgrades). Without it the MSI stops before installing anything and its log says "No CA pin". The service always runs with `--ca C:\ProgramData\SecurityIQ\ca.pem`. |
| `PURGE_STATE` | `1` on uninstall: also delete `C:\ProgramData\SecurityIQ`. |

```
msiexec /i securityiq-agent-1.2.3-x64.msi /qn /l*v C:\Windows\Logs\siq-install.log ^
        SERVER_URL=https://securityiq.corp.example CA_FILE=C:\path\to\ca.pem ^
        ENROLMENT_TOKEN_FILE=C:\path\to\siq.token
```

Linux and macOS enforce the same rule: the packages and `securityiq-enrol`
refuse to go on without a CA pin (section 1a).

The MSI installs the files and the service, and sets the folder permissions.
It then enrols the device by running `securityiq-agent.exe join` with the
token, and starts the service. If enrolment fails (bad or expired token,
server unreachable), the install fails and rolls back. Check
`C:\ProgramData\SecurityIQ\enrol.log` and the MSI log. If no token is given,
the agent is installed but stays stopped until you enrol it.

### Intune (Win32 app)

1. Wrap the MSI with the Microsoft Win32 Content Prep Tool. You can also use
   `scripts/deploy/intune/package.ps1`.
2. Install command, with `ca.pem` in the package next to the MSI (the MSI
   finds it there; a `CA_FILE` value must be a full path):
   `msiexec /i securityiq-agent-1.2.3-x64.msi /qn SERVER_URL=https://securityiq.corp.example ENROLMENT_TOKEN=<fleet token>`
3. Uninstall command: `msiexec /x {product code} /qn`
4. Install behaviour: System.
5. Detection: use `scripts/deploy/intune/detect.ps1`. It checks that the
   service is running and the device is enrolled. The MSI product code
   alone is not enough.
6. When the wave is done, let the token expire or revoke it. Upgrades of
   devices that are already enrolled do not need the token.

### Group Policy

Use a **computer startup script**: `scripts/deploy/gpo/deploy-securityiq-agent.ps1`.
It runs as SYSTEM, skips devices that are already enrolled and running, and
passes a token file and `ca.pem` (next to the script, required) to the MSI. Put the token file on a share that only the
target computer accounts can read. Remove the file after the wave.

GPO "Software installation" cannot pass properties to an MSI. If you use it,
build a transform (`.mst`) that sets `SERVER_URL` and `ENROLMENT_TOKEN_FILE`,
and put `ca.pem` next to the `.msi` on the share.

### Testing without the MSI

`scripts/install-agent.ps1` (PowerShell 5.1) does the same steps from a
release folder. Run it from an elevated prompt:

```
.\install-agent.ps1 -Server https://securityiq.corp.example -CaFile .\ca.pem `
    -Binary .\securityiq-agent-windows-amd64.exe -TokenFile .\siq.token
.\install-agent.ps1 -Uninstall               # keeps C:\ProgramData\SecurityIQ
.\install-agent.ps1 -Uninstall -PurgeState   # deletes it too
```

### Is it running?

```
Get-Service SecurityIQAgent
sc.exe query SecurityIQAgent
Get-Content C:\ProgramData\SecurityIQ\logs\agent.log -Tail 50
Get-Content C:\ProgramData\SecurityIQ\health.json   # updated after each successful server contact
```

Logs in `C:\ProgramData\SecurityIQ\logs\`:

- `agent.log`: the service. It rotates at 10 MB.
- `apply-update.log`: self-updates.
- `C:\ProgramData\SecurityIQ\enrol.log`: enrolment.

## 4. macOS

**Files:** `/Library/SecurityIQ/` (binary in `bin/`, helpers in `libexec/`).
**State:** `/Library/Application Support/SecurityIQ`, root:wheel, mode 0700. Not `/usr/local/var`: on Intel Macs Homebrew gives that directory to the user, who could swap the agent's state (review SR-06). The postinstall moves an existing `/usr/local/var/securityiq` across only when no non-root user could have changed it; otherwise the Mac must enrol again.
**Logs:** `/Library/Logs/SecurityIQ/agent.log`, `apply-update.log`.
**Daemons:** `/Library/LaunchDaemons/com.securityiq.agent.plist`
(RunAtLoad, KeepAlive) and `com.securityiq.agent.updater.plist`. The agent
runs `serve --config /Library/SecurityIQ/etc/config.json --ca /Library/SecurityIQ/etc/ca.pem`.

**CA pin first.** The package's preinstall refuses to install unless
`ca.pem` is in the same folder as the `.pkg` or
`/Library/SecurityIQ/etc/ca.pem` (root:wheel, 0644) already exists
(section 1a). With Jamf, `stage-ca.sh` at priority Before does this.

A `.pkg` cannot receive parameters. There are two ways to enrol:

1. **Env file (recommended for MDM).** Before you install the package, have
   the MDM create `/Library/SecurityIQ/etc/enrol.env`, owner root:wheel,
   mode 0600:

   ```
   SECURITYIQ_SERVER=https://securityiq.corp.example
   SECURITYIQ_ENROLMENT_SECRET=<fleet token>
   SECURITYIQ_CA_FILE=/path/ca.pem      # if ca.pem is not staged otherwise
   ```

   The package's postinstall enrols the device and starts the agent. The
   file is then deleted. A file that root does not own, or that has any
   other mode, is refused.
2. **After install.** Run
   `sudo /Library/SecurityIQ/libexec/securityiq-enrol --server https://...`
   with `SECURITYIQ_ENROLMENT_SECRET` (or `SECURITYIQ_ENROLMENT_SECRET_FILE`)
   in its environment. With Jamf use `scripts/deploy/jamf/enrol-agent.sh`.
   With an Intune platform script use
   `scripts/deploy/intune/macos-platform-script.sh`.

The agent also needs a **Full Disk Access** (PPPC) profile for
`com.securityiq.agent`, pushed by the MDM. Without it, file monitoring and
scans cannot see protected folders.

Is it running?

```
sudo launchctl print system/com.securityiq.agent | grep -E 'state|pid'
sudo tail -n 50 /Library/Logs/SecurityIQ/agent.log
```

Building the `.pkg`: run `scripts/package-macos.sh --version X.Y.Z` on a Mac.
See the header of that script for signing (Developer ID Application and
Installer certificates) and notarisation (`notarytool` and `stapler`).

## 5. Linux

**Binary:** `/usr/bin/securityiq-agent`. **Helpers:** `/usr/libexec/securityiq-agent/`.
**Config:** `/etc/securityiq/agent.env`. It holds no secrets.
**State:** `/var/lib/securityiq`, mode 0700, root only.
**Service:** `securityiq-agent.service`. It starts early in boot, before
the network is configured, so an isolated device stays isolated after a
reboot. It runs as root with a limited set of capabilities, read-only `/usr`
and `/etc`, and `NoNewPrivileges`. It restarts automatically.
**Updates:** `securityiq-agent-update.path` and `.timer` apply signed
updates that the agent has downloaded.

### Enrolment

Use either of these:

- **Env file (recommended).** Before you install the package, create
  `/etc/securityiq/enrol.env`, owner root, mode 0600:

  ```
  sudo install -d -m 0755 /etc/securityiq
  sudo install -m 0600 /dev/null /etc/securityiq/enrol.env
  sudoedit /etc/securityiq/enrol.env
  #   SECURITYIQ_SERVER=https://securityiq.corp.example
  #   SECURITYIQ_ENROLMENT_SECRET=<fleet token>
  #   SECURITYIQ_CA_FILE=/path/ca.pem
  ```

  Config management (Ansible, Puppet, Salt) can template this file with
  mode 0600 and then install the package. The post-install step enrols the
  device, enables and starts the service, and deletes the file.
- **Environment.** Keep the token off the command line:

  ```
  read -rs SECURITYIQ_ENROLMENT_SECRET && export SECURITYIQ_ENROLMENT_SECRET
  sudo --preserve-env=SECURITYIQ_ENROLMENT_SECRET SECURITYIQ_SERVER=https://securityiq.corp.example \
       SECURITYIQ_CA_FILE=/path/ca.pem apt-get install ./securityiq-agent_1.2.3_amd64.deb
  ```

The CA pin is required (section 1a); without one the install fails with
"no CA pin". The service runs `securityiq-agent serve --ca /etc/securityiq/ca.pem`.
If the device does not enrol (bad token, server unreachable), the package still installs. The service stays
stopped, and you can enrol later with
`sudo /usr/libexec/securityiq-agent/securityiq-enrol`.

### Install

```
sudo apt-get install ./securityiq-agent_1.2.3_amd64.deb         # Debian/Ubuntu
sudo dnf install ./securityiq-agent-1.2.3-1.x86_64.rpm          # RHEL/Fedora
tar -xzf securityiq-agent_1.2.3_linux_amd64.tar.gz               # any distro with systemd
sudo ./securityiq-agent_1.2.3_linux_amd64/install.sh
```

The `.tar.gz` contains the same files as the packages, a `SHA256SUMS` file
and `install.sh`.

### Is it running?

```
systemctl status securityiq-agent
journalctl -u securityiq-agent -n 100
journalctl -u securityiq-agent-update            # self-updates
sudo cat /var/lib/securityiq/health.json          # updated after each successful server contact
sudo cat /var/lib/securityiq/enrol.log            # enrolment
```

### Patching hosts

If the agent installs OS patches on a host (patch or software modules),
enable the drop-in. Package managers need to write to `/usr` and `/etc`:

```
sudo install -D -m 0644 /usr/share/securityiq-agent/systemd/patch-override.conf \
     /etc/systemd/system/securityiq-agent.service.d/patch.conf
sudo systemctl daemon-reload && sudo systemctl restart securityiq-agent
```

## 6. Upgrades

Install the newer package the same way as the first time. You do not need a
token: the device is already enrolled. State (identity, credentials, queued
events, quarantine) is **never** deleted on upgrade.

| OS | Upgrade |
| --- | --- |
| Windows | `msiexec /i` the newer MSI (major upgrade), or supersede the Intune app |
| macOS | install the newer `.pkg` |
| Linux | `apt-get install` / `dnf upgrade` the newer package, or run the newer tarball's `install.sh` |

The agent can also update itself. The server sends a signed binary. The
updater (systemd path unit, launchd job or Windows scheduled task) checks
the signature again, swaps the binary, and waits for the new version to
contact the server. If it does not contact the server within 5 minutes, the
updater rolls back to the old binary. A rolled-back version is not retried
automatically.

Downgrades are refused. To go back to an older version, uninstall and then
reinstall.

## 7. Uninstall

| OS | Keep state (can re-install without re-enrolling) | Remove everything |
| --- | --- | --- |
| Windows | `msiexec /x {product code} /qn` | add `PURGE_STATE=1` |
| macOS | `sudo launchctl bootout system/com.securityiq.agent.updater; sudo launchctl bootout system/com.securityiq.agent; sudo rm -rf /Library/SecurityIQ /Library/LaunchDaemons/com.securityiq.agent*.plist` | also `sudo rm -rf "/Library/Application Support/SecurityIQ" /Library/Logs/SecurityIQ` |
| Debian/Ubuntu | `sudo apt-get remove securityiq-agent` | `sudo apt-get purge securityiq-agent` |
| RHEL/Fedora | `sudo dnf remove securityiq-agent` | then `sudo rm -rf /etc/securityiq /var/lib/securityiq` |
| Tarball | `sudo ./install.sh --uninstall` | `sudo ./install.sh --uninstall --purge` |

Uninstalling stops the service first. It **does not release a network
isolation**: an isolated device stays isolated (Windows: persistent WFP
filters; Linux: the nftables table until reboot) and the uninstaller prints
and logs a warning. Release from the console first, or use the break-glass
scripts (`docs/agent/DEPLOY-INTERNAL.md`, section 14a). If you remove everything, the device
must enrol again with a new token. Also retire the device in the console.

## 8. Troubleshooting

| Symptom | Check |
| --- | --- |
| Service installed but stopped | Not enrolled. Look at `enrol.log` in the state folder, then enrol with a valid token. |
| `enrolment: ... token` errors | The token has expired, been revoked or reached its device cap. Create a new fleet token. |
| `enrol.env must be mode 0600` | Fix the owner and mode: root, 0600. |
| "no CA pin", or the agent log says "a pinned control-plane CA is required" | Stage `ca.pem` (section 1a) and install again. |
| Agent log: "unsafe state directory" | The state folder, a parent folder, or something inside it is owned or writable by someone other than root / SYSTEM / Administrators, or holds a link. Reinstall the package: it moves the folder aside (`*.untrusted-<time>`) and the device enrols again. |
| Agent restarts in a loop | Read the agent log. A bad server URL or a CA mismatch shows up there. |
| Linux quarantine fails with "read-only file system" | The file is under `/usr` or `/etc`, which the service cannot write. Enable the patch drop-in only if this host really needs it. |

## For maintainers

- Layout and hooks: `packaging/linux/build-packages.sh` (one staging tree for
  the `.deb`, `.rpm` and `.tar.gz`), `packaging/linux/package-hooks`,
  `packaging/common/securityiq-enrol`, `packaging/macos/`,
  `packaging/windows/agent.wxs`.
- Build: `scripts/package-linux.sh`, `scripts/package-macos.sh` (Mac only),
  `packaging/windows/build-msi.ps1` (Windows only).
- Test: `scripts/test-packaging.sh` checks script syntax and shellcheck, the
  systemd units with `systemd-analyze verify`, the package layout and file
  modes, and a sandboxed install, upgrade, uninstall and purge.
- Never commit built packages, binaries, certificates or tokens
  (CLAUDE.md rule 9).

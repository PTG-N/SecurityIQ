# SecurityIQ endpoint agent: installing, upgrading and removing it

This guide is for IT administrators. It covers Windows, macOS and Linux.

The agent is one program, `securityiq-agent`. It runs as a system service,
and it talks only to your SecurityIQ server over mutual TLS. To start, each
device needs two things:

- the **server URL**, for example `https://securityiq.corp.example`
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

## 2. Packages

| OS | File | Built where |
| --- | --- | --- |
| Windows x64 / ARM64 | `securityiq-agent-<ver>-x64.msi`, `-arm64.msi` | Windows CI runner (WiX v4) |
| macOS (Intel + Apple silicon) | `securityiq-agent-<ver>.pkg` | macOS CI runner |
| Debian, Ubuntu | `securityiq-agent_<ver>_amd64.deb`, `_arm64.deb` | Linux (CI or `scripts/package-linux.sh`) |
| RHEL, Fedora, SUSE | `securityiq-agent-<ver>-1.x86_64.rpm`, `.aarch64.rpm` | Fedora container in CI |
| Any Linux with systemd | `securityiq-agent_<ver>_linux_amd64.tar.gz`, `_arm64` | Linux (CI or `scripts/package-linux.sh`) |

Release builds come from `.github/workflows/agent-release.yml` with a
`SHA256SUMS` file. Check the checksum before you deploy. Production builds
must be signed: Authenticode for Windows, Developer ID plus notarisation for
macOS. Unsigned builds are for pilots only.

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
| `CA_FILE` | PEM file pinning the server's CA. Needed for the first enrolment (review SR-05): the command key the device learns at enrolment is the root of trust for every later command, so a TLS-inspecting proxy must not be able to answer it. |
| `ALLOW_SYSTEM_ROOTS` | `1`: enrol without `CA_FILE`, trusting every CA in the Windows store. Pilots only. |
| `PURGE_STATE` | `1` on uninstall: also delete `C:\ProgramData\SecurityIQ`. |

```
msiexec /i securityiq-agent-1.2.3-x64.msi /qn /l*v C:\Windows\Logs\siq-install.log ^
        SERVER_URL=https://securityiq.corp.example CA_FILE=C:\path\to\securityiq-ca.pem ^
        ENROLMENT_TOKEN_FILE=C:\path\to\siq.token
```

Linux and macOS enforce the same rule: `securityiq-enrol` refuses a first
enrolment without `--ca` / `SECURITYIQ_CA_FILE` (or an installed
`ca.pem`) unless `--allow-system-roots` / `SECURITYIQ_ALLOW_SYSTEM_ROOTS=1`
is given.

The MSI installs the files and the service, and sets the folder permissions.
It then enrols the device by running `securityiq-agent.exe join` with the
token, and starts the service. If enrolment fails (bad or expired token,
server unreachable), the install fails and rolls back. Check
`C:\ProgramData\SecurityIQ\enrol.log` and the MSI log. If no token is given,
the agent is installed but stays stopped until you enrol it.

### Intune (Win32 app)

1. Wrap the MSI with the Microsoft Win32 Content Prep Tool. You can also use
   `scripts/deploy/intune/package.ps1`.
2. Install command:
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
passes a token file to the MSI. Put the token file on a share that only the
target computer accounts can read. Remove the file after the wave.

GPO "Software installation" cannot pass properties to an MSI. If you use it,
build a transform (`.mst`) that sets `SERVER_URL` and `ENROLMENT_TOKEN_FILE`.

### Testing without the MSI

`scripts/install-agent.ps1` (PowerShell 5.1) does the same steps from a
release folder. Run it from an elevated prompt:

```
.\install-agent.ps1 -Server https://securityiq.corp.example `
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
(RunAtLoad, KeepAlive) and `com.securityiq.agent.updater.plist`.

A `.pkg` cannot receive parameters. There are two ways to enrol:

1. **Env file (recommended for MDM).** Before you install the package, have
   the MDM create `/Library/SecurityIQ/etc/enrol.env`, owner root:wheel,
   mode 0600:

   ```
   SECURITYIQ_SERVER=https://securityiq.corp.example
   SECURITYIQ_ENROLMENT_SECRET=<fleet token>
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
  ```

  Config management (Ansible, Puppet, Salt) can template this file with
  mode 0600 and then install the package. The post-install step enrols the
  device, enables and starts the service, and deletes the file.
- **Environment.** Keep the token off the command line:

  ```
  read -rs SECURITYIQ_ENROLMENT_SECRET && export SECURITYIQ_ENROLMENT_SECRET
  sudo --preserve-env=SECURITYIQ_ENROLMENT_SECRET SECURITYIQ_SERVER=https://securityiq.corp.example \
       apt-get install ./securityiq-agent_1.2.3_amd64.deb
  ```

If the device does not enrol, the package still installs. The service stays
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

Uninstalling stops the service first. If you remove everything, the device
must enrol again with a new token. Also retire the device in the console.

## 8. Troubleshooting

| Symptom | Check |
| --- | --- |
| Service installed but stopped | Not enrolled. Look at `enrol.log` in the state folder, then enrol with a valid token. |
| `enrolment: ... token` errors | The token has expired, been revoked or reached its device cap. Create a new fleet token. |
| `enrol.env must be mode 0600` | Fix the owner and mode: root, 0600. |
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

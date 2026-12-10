# Pushing the SecurityIQ agent through your existing device management

Wrappers, per platform, that install the **packaged** SecurityIQ agent (MSI,
`.pkg`, and on Linux `.deb`/`.rpm`, built by `.github/workflows/agent-release.yml`
from `packaging/`) and enrol it with a one-time token. During the migration
off Wazuh they can still install the Wazuh agent alongside; that part is
optional and off unless you stage the Wazuh files or pass `-IncludeWazuh`.

| Platform | Files | Runs as | Idempotent via |
|---|---|---|---|
| GPO (Windows, on-prem AD) | `gpo/deploy-securityiq-agent.ps1` | SYSTEM, every boot | Skips when `SecurityIQAgent` is running and enrolled |
| Intune, Windows (Win32 app) | `intune/package.ps1`, `install.cmd`, `install.ps1`, `uninstall.ps1`, `detect.ps1` | SYSTEM | Detection rule: service running **and** enrolled |
| Intune, macOS (Platform script) | `intune/macos-platform-script.sh` | root, at check-in | Skips when enrolled and the daemon is loaded |
| Jamf Pro (macOS) | `jamf/build-pkg.sh`, `stage-ca.sh` (Before), `enrol-agent.sh` (After) (+ `write-wazuh-envs.sh` only with Wazuh) | root, Policy | `securityiq-enrol` is a no-op once enrolled |
| Linux | `scripts/install-agent.sh --package …` or your config management running `apt-get`/`dnf` with the token in the environment | root | Package manager + `package-hooks` |

## The CA pin is required

Every wrapper needs the control plane's CA certificate as `ca.pem`; the
agent refuses to start without it and never trusts the OS certificate
store (review SR-05). Intune (Windows): `ca.pem` in the package folder,
next to the MSI. GPO: `ca.pem` next to the script and the MSI. Jamf:
`stage-ca.sh` at priority Before. Intune (macOS): the base64 PEM in
`macos-platform-script.sh`. Details: `packaging/README.md`, section 1a.

## How the token travels

A per-device token is **single use** (agent-control burns it on success); a
fleet token is reusable until it expires. Either way it should not appear on a
command line: the agent records process command lines, so
a token in any running process's arguments ends up in its spool.

- Windows: a token **file** whose path is passed to the MSI
  (`ENROLMENT_TOKEN_FILE=`) or to `install-agent.ps1 -TokenFile`. The MSI's
  configure action runs the agent's enrolment with the token in that child
  process's environment only. A local token file must be SYSTEM/Administrators
  owned and is deleted after enrolment. Deployment logs go to
  `%SystemRoot%\Logs\SecurityIQ`, not into the agent's state folder.
- macOS: the `.pkg` cannot receive deployment parameters, so it installs
  only; `securityiq-enrol` runs afterwards with `SECURITYIQ_ENROLMENT_SECRET`
  in its environment. Jamf passes Script Parameters as arguments, so the
  token is in `enrol-agent.sh`'s argument list while it runs; the agent is
  not running yet on an unenrolled Mac and the token is burned on success.
- Linux: `SECURITYIQ_ENROLMENT_SECRET` or `SECURITYIQ_ENROLMENT_SECRET_FILE`
  in the environment of `apt-get`/`dnf`/`rpm`; the postinst passes it on.

**Fleets.** Decision 9 (applied 9 Dec 2026) added fleet enrolment tokens:
one token enrols up to `max_devices` devices until it expires (at most 90
days) or is revoked, so one value can go to a whole Intune assignment, Jamf
Policy or GPO. Create one token per rollout wave. The MSI also takes it
directly as the Hidden property `ENROLMENT_TOKEN`, and Linux and macOS read it
from a root-only `enrol.env`. See `packaging/README.md` for the per-OS steps.

**Always pilot first.** Scope the GPO link, the Intune assignment and the
Jamf scope to 25–50 devices before anything wider (waves in
`docs/AGENT-DEPLOYMENT.md`).

## Known gaps

- Nothing here has run on a real Windows host or Mac yet. CI builds the MSI
  and `.pkg`, installs the MSI on `windows-latest` (with and without a CA
  pin) and smoke-tests the Windows service.

## Wazuh during the migration

`write-wazuh-envs.sh` is still used when a Jamf Policy also carries the
Wazuh package: Wazuh's macOS installer reads `/tmp/wazuh_envs` **during its
own install**, so that script must run with priority **Before** the Packages
payload and `enrol-agent.sh` **After** it (it starts Wazuh and deletes the
file). Get the priorities wrong and Wazuh enrols with no manager, silently.
Drop the Wazuh package, `write-wazuh-envs.sh` and its parameters from the
Policy once the SecurityIQ agent has replaced Wazuh on that scope.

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
| Jamf Pro (macOS) | `jamf/build-pkg.sh`, `enrol-agent.sh` (+ `write-wazuh-envs.sh` only with Wazuh) | root, Policy | `securityiq-enrol` is a no-op once enrolled |
| Linux | `scripts/install-agent.sh --package …` or your config management running `apt-get`/`dnf` with the token in the environment | root | Package manager + `package-hooks` |

## How the token travels

The token is **single use** (agent-control burns it on success) and must
never appear on a command line: the agent records process command lines, so
a token in any running process's arguments ends up in its spool.

- Windows: a token **file** whose path is passed to the MSI
  (`ENROLMENT_TOKEN_FILE=`) or to `install-agent.ps1 -TokenFile`. The MSI's
  configure action runs the agent's enrolment with the token in that child
  process's environment only.
- macOS: the `.pkg` cannot receive deployment parameters, so it installs
  only; `securityiq-enrol` runs afterwards with `SECURITYIQ_ENROLMENT_SECRET`
  in its environment. Jamf passes Script Parameters as arguments, so the
  token is in `enrol-agent.sh`'s argument list while it runs; the agent is
  not running yet on an unenrolled Mac and the token is burned on success.
- Linux: `SECURITYIQ_ENROLMENT_SECRET` or `SECURITYIQ_ENROLMENT_SECRET_FILE`
  in the environment of `apt-get`/`dnf`/`rpm`; the postinst passes it on.

**Fleets.** One token enrols one device. GPO supports per-computer token
files (`tokens\<COMPUTERNAME>.token`, ACL'd to that computer account). Intune
Win32 apps, Intune platform scripts and Jamf Policies deliver the same value
to every device, so with today's server they enrol one device each. The fix
is server-side: `docs/agent/proposals/release-fleet-enrolment-tokens.md`.

**Always pilot first.** Scope the GPO link, the Intune assignment and the
Jamf scope to 25–50 devices before anything wider (waves in
`docs/AGENT-DEPLOYMENT.md`).

## Known gaps

- Nothing here has run on a real Windows host or Mac yet. CI builds the MSI
  and `.pkg` and smoke-tests the Windows service on `windows-latest`.
- The Windows service entry point and the `join` / `apply-update` agent
  commands are proposals for the core lane
  (`docs/agent/proposals/release-windows-service.md`,
  `release-apply-update.md`). Until they land, the Windows service cannot
  start (SCM error 1053) and staged updates are left unapplied.

## Wazuh during the migration

`write-wazuh-envs.sh` is still used when a Jamf Policy also carries the
Wazuh package: Wazuh's macOS installer reads `/tmp/wazuh_envs` **during its
own install**, so that script must run with priority **Before** the Packages
payload and `enrol-agent.sh` **After** it (it starts Wazuh and deletes the
file). Get the priorities wrong and Wazuh enrols with no manager, silently.
Drop the Wazuh package, `write-wazuh-envs.sh` and its parameters from the
Policy once the SecurityIQ agent has replaced Wazuh on that scope.

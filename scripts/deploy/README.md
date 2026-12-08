# Pushing the agents through your existing device management

Example wrappers, per platform, that install **both** the native SecurityIQ
agent and the Wazuh agent in one pass — bundled deliberately, so an endpoint
gets one change window instead of two separate rollouts. None of these
reimplement enrolment: each one stages the real installers (`install-agent.sh`
/ `install-agent.ps1`, and Wazuh's own MSI/PKG) and calls them with the same
arguments running them by hand would use (see `docs/AGENT-DEPLOYMENT.md`).

Wazuh's installer does install **and** enrol in one step — its `WAZUH_*`
values are read by the installer itself, which then talks to
`WAZUH_REGISTRATION_SERVER` directly. That's different from the native agent's
separate install-then-enrol flow, and it's why the two are wired up
differently below.

| Platform | Directory | Runs as | Idempotent via |
|---|---|---|---|
| GPO (Windows, on-prem AD) | `gpo/` | SYSTEM, on every boot | Marker file — GPO startup scripts have no built-in "run once" |
| Intune, Windows (Win32 app) | `intune/` | SYSTEM, via Intune Management Extension | Intune's own detection rule (`detect.ps1`), checking **both** services |
| Intune, macOS (Platform script) | `intune/macos-platform-script.sh` | root, at check-in | Marker file |
| Jamf Pro (macOS) | `jamf/` | root, via Policy | Marker file |

## Before using any of these against a real fleet

**The shared-secret caveat.** Every wrapper here reads or is handed one of two
static secrets: `AGENT_ENROLMENT_SECRET` (checked in `IngestService.enrol()`
as one secret per tenant) for the native agent, and the Wazuh registration
password for Wazuh — two different secrets, but each is still **one value for
the whole rollout**, not per-device. The comment in `IngestService.enrol()`
describes a per-device, single-use token as the production answer — **that
endpoint does not exist yet**. Until it does, treat both secrets like
passwords: restrict who can read the GPO SYSVOL files / Intune package
content / Jamf script parameters, and rotate them if any leak.

**Three known gaps, same category as the AWX finding in `docs/tools-setup.md`:**
- No MSI/PKG/DEB installer packages exist for the native agent — these scripts
  install it from the raw binary in `dist/agent/`. (Wazuh's own MSI/PKG *are*
  real signed packages — that part is the vendor's, not built here.)
- The Windows path (`install-agent.ps1`, and by extension `gpo/` and
  `intune/install.ps1`) has not been run against a real Windows host.
- None of the Wazuh install steps here have been run against a real Wazuh
  manager either — verify on the pilot machines before trusting the
  automation.

**Always pilot first.** Scope the GPO link, the Intune assignment, and the
Jamf Smart Group to a small pilot group (25–50 devices) before anything
department-wide — see the wave-based rollout in
`docs/AGENT-DEPLOYMENT.md` §"Fleet deployment".

## Layout

```
deploy/
├── gpo/
│   └── deploy-securityiq-agent.ps1   # native agent + Wazuh MSI, one script
├── intune/
│   ├── package.ps1                   # builds the .intunewin
│   ├── install.cmd                   # thin wrapper — calls install.ps1
│   ├── install.ps1                   # native agent + Wazuh MSI, the real logic
│   ├── detect.ps1                    # Win32 app detection rule — checks BOTH services
│   └── macos-platform-script.sh      # native agent + Wazuh PKG, one script
└── jamf/
    ├── build-pkg.sh                  # builds SecurityIQAgentFiles.pkg (stages files only)
    ├── write-wazuh-envs.sh           # Policy Script, priority BEFORE Packages payload
    └── enrol-agent.sh                # Policy Script, priority AFTER Packages payload
```

### Why Jamf needs two scripts, not one

Wazuh's macOS package reads its configuration from `/tmp/wazuh_envs` **during
its own install**, which happens in the Policy's Packages payload. If a single
script wrote that file and also installed the SecurityIQ agent, running it
after the Packages payload (the natural place, since the SecurityIQ agent
needs `SecurityIQAgentFiles.pkg` already staged) would write the env file
**after** Wazuh's installer had already read it — silently, no error, Wazuh
just enrols with no manager configured.

`write-wazuh-envs.sh` runs first (Policy Scripts payload, priority set to
**Before**), then the Packages payload installs both `.pkg`s, then
`enrol-agent.sh` runs last (priority **After**) to install the native agent
and start the Wazuh service. Get the priorities wrong and this fails
silently — it is the one step in this whole folder most worth double-checking
by hand on the pilot machines.

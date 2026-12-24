# SecurityIQ local pilot: one command, one machine

This runs the whole SecurityIQ agent pilot on **one Windows (or Linux)
machine with Docker Desktop**: the database, the API, the web console and
the secure entrance for agents. You then install the agent on a test VM
(or, for a quick look, on the same machine), see it appear in the console
under **Agent Fleet**, and start actions on it from the console.

> **Not for production.** It signs everyone in without a password (only on
> this machine: the console and API listen on `127.0.0.1`), keeps its keys
> in files, and fills in owner / business unit / network zone of test
> devices as "local pilot (assumed)" so the safety gates can pass. The API
> refuses all of these switches when it runs in production.

> **Warning: test isolation on a VM, never on the machine that runs
> Docker.** An isolated device can reach only this machine's agent entrance.
> Isolating the Docker machine itself would cut it off from everything else
> (and Docker Desktop's own networking may then fail).

---

## 1. One-time set-up

1. **Install Docker Desktop** from <https://www.docker.com/products/docker-desktop/>
   (Windows 10/11 64-bit; accept "Use WSL 2"). Start it and wait until the
   whale icon says **Engine running**. Give it at least 4 GB of memory
   (Settings → Resources) if your machine allows.
2. **Install Git** from <https://git-scm.com/download/win> (defaults are fine).
3. **Get the code.** Open **PowerShell** (Start → type `powershell`) and run:

   ```powershell
   cd $HOME
   git clone https://github.com/PTG-N/SecurityIQ.git
   cd SecurityIQ
   git checkout lane/local-stack
   ```

Linux: install Docker Engine with the Compose plugin, `git clone` the same
way, and use `scripts/local-pilot.sh` wherever this guide says
`local-pilot.ps1`.

## 2. Start it: the one command

In PowerShell, in the `SecurityIQ` folder:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\local-pilot.ps1 up
```

Linux: `scripts/local-pilot.sh up`

The first run builds everything and takes **5 to 15 minutes**; later runs
take about a minute. Windows may ask whether Docker may use the network:
allow **private networks** (the VMs need to reach port 8443).

When it finishes it prints:

- **Console:** `http://localhost:3100`
- **Sign-in:** the two users below
- **Enrolment token:** a long `siqe1.…` value; it lets up to 20 devices join
  for 14 days. Treat it like a password.
- **Agent kit folder:** `deploy\local-pilot\.state\agent` (the agent
  programs, `ca.pem`, the rules file, the installers and the isolation
  break-glass scripts; no secrets)
- **The exact commands** to run the agent on a Windows VM, a Linux VM or
  this machine, already filled in with this machine's address.

Everything secret (database passwords, keys, certificates) is created on
your machine in `deploy\local-pilot\.state`. Git ignores that folder; never
copy it anywhere except the `agent` sub-folder.

## 3. Open the console and sign in

Open **<http://localhost:3100>** in a browser **on this machine**. Choose:

| User | Use it to |
| --- | --- |
| **Local pilot: Admin** (`pilot-admin@securityiq.dev`) | everything: devices, tokens, policy, propose and execute actions, release, restore, revoke, download evidence |
| **Local pilot: Approver** (`pilot-approver@securityiq.dev`) | approve isolate and evidence collection (a second person must approve; the admin cannot approve their own request) |

Switch user with **Sign out** (bottom left) and pick the other one.

This password-less **development sign-in exists only in pilot mode**
(`AUTH_MODE=dev` in `docker-compose.yml`). The API refuses it in production,
where the console signs in through the identity provider with MFA
(`docs/agent/IDENTITY.md`).

**Optional: try the identity-provider sign-in in the pilot.** With a test
app registration in your Entra tenant (redirect URI
`http://localhost:8000/auth/callback`, app roles as in IDENTITY.md 9.3),
set these before `local-pilot up`; the sign-in page then shows
**Sign in with …** above the pilot users:

```powershell
$env:SIQ_OIDC_ISSUER = 'https://login.microsoftonline.com/<directory id>/v2.0'
$env:SIQ_OIDC_CLIENT_ID = '<application id>'
$env:SIQ_OIDC_CLIENT_SECRET = '<client secret>'   # test registration only
$env:SIQ_OIDC_PROVIDER_NAME = 'People Tech'
```

Private access with your IdP user: on the agent machine open
`http://127.0.0.1:3128/signin` in a browser, sign in (MFA), and the access
gateway then knows who you are (`docs/agent/IDENTITY.md` section 8).

Then click **Agent Fleet** in the left menu. The **Overview** shows a
readiness card that says **Not ready**: for the local pilot that is
expected (it lists "development mode", "AUTH_MODE is dev" and
"AGENT_DEV_ASSUMED_IDENTITY"); nothing else should be red.

## 4. Run the agent

### On a Windows VM (recommended)

1. Copy the folder `deploy\local-pilot\.state\agent` to the VM (shared
   folder, USB, or a file share).
2. On the VM, open **PowerShell as administrator** (right-click → Run as
   administrator), go to the copied folder (`cd C:\path\to\agent`) and run
   the two "Windows VM" lines that `up` printed, for example:

   ```powershell
   $env:SECURITYIQ_ENROLMENT_SECRET = 'siqe1.…'
   .\securityiq-agent-windows-amd64.exe serve --server https://192.168.1.20:8443 --ca .\ca.pem --rules .\rules\baseline.json --state C:\siq-test\agent-state
   ```

   It prints `enrolled device DEV-…` and keeps running (leave the window
   open; Ctrl+C stops it). To install it as a Windows service instead, run
   the `install-agent.ps1` line that `up` printed.
3. The VM must reach this machine on port **8443**. If it does not
   enrol, see Troubleshooting.

### On a Linux VM

Copy the same folder, then run the printed `sudo env SECURITYIQ_ENROLMENT_SECRET=… ./securityiq-agent-linux-amd64 serve …`
line in it.

### On this machine (quick look only, never isolate it)

Run the "This machine" lines that `up` printed in an **administrator**
PowerShell. It connects to `https://localhost:8443`.

Lost the token? `powershell -ExecutionPolicy Bypass -File scripts\local-pilot.ps1 token`
prints a new one with the commands.

## 5. See the device

**Agent Fleet → Devices**: the device appears within a minute with the
state **online**. Click it. The device page shows module health, the
policy version, certificates and, from top to bottom, the action panels
described next. Give a new device **2 to 5 minutes**: the **prevent** module
says "degraded … no verified signature set" until it has loaded the test
rule set, and the first posture report sets the identity score the safety
gates need.

## 6. The actions: where to click and what you see on the device

All on the device page (Agent Fleet → Devices → your device), signed in as
**Local pilot: Admin** unless it says otherwise.

### Run an approved query

**Run an approved query** → choose `processes` (or another) → **Run query**.
In a few seconds the panel shows "N rows" and a table of the running
processes; the command appears under **Recent commands** as *succeeded*.
Nothing changes on the device.

### Isolate (through the approval flow) - on a VM

1. **Response actions (approval flow)** → Action *Isolate endpoint
   (network)* → **Propose**. A row `RESP-…` appears with status *proposed*.
2. **Sign out**, sign in as **Local pilot: Approver**, open the same device,
   press **Approve** on that row. Sign out, sign in as **Admin** again.
3. Optional: **Gates** shows the eight decision gates, all ✓.
4. **Execute**. The row says what was sent; **Recent commands** shows
   `ISOLATE_ENDPOINT` going queued → delivered → succeeded, and the top of
   the page shows **Isolated**.

On the VM: web browsing and pings stop working; the agent keeps talking to
this machine (the console still updates).

### Release (single person, with a reason)

**Reversals** → on the `ISOLATE_ENDPOINT` row press **Release isolation** →
type a reason (required) → confirm. `RELEASE_ISOLATION` appears under Recent
commands and succeeds; **Isolated** disappears. On the VM the network works
again. The audit log records your name and reason.

### Quarantine and restore (harmless test file)

`up` already published a harmless test rule called **SIQ_Test_Marker**.

1. On the VM create a folder with a test file holding only the marker text:

   Windows (PowerShell):
   ```powershell
   New-Item -ItemType Directory -Force C:\siq-marker | Out-Null
   Set-Content -NoNewline -Encoding ascii C:\siq-marker\siq-marker.txt 'SIQ-TEST-MALWARE-MARKER-7F3A2C'
   ```
   Linux: `mkdir -p /tmp/siq-marker && printf 'SIQ-TEST-MALWARE-MARKER-7F3A2C' > /tmp/siq-marker/siq-marker.txt`
2. In the console: **Scan a folder** → `C:\siq-marker` (or `/tmp/siq-marker`)
   → **Scan**. The result says "1 malicious".
3. **Automatic quarantines** lists the file (rule `SIQ_Test_Marker`,
   *quarantined*). On the VM the file is gone.
4. **Restore…** → reason → **Restore file**. The restore turns *succeeded*;
   on the VM the file is back. (Do not scan the folder again, or it is
   quarantined again; delete it when done.)

If the scan says no signature set is loaded, wait 5 minutes after the
agent's first start (or run `scripts\local-pilot.ps1 up` again, which
publishes a new policy version and makes the agent reload at once).

### Evidence collection with upload and download

1. **Response actions (approval flow)** → *Collect evidence (artefact)* →
   Artefact `triage` → **Propose**.
2. Approve it as **Local pilot: Approver** (as for isolation), then
   **Execute** as Admin.
3. `COLLECT_ARTEFACT` goes *accepted* → *succeeded* within a minute or two;
   **Evidence uploads** on the device page (or **Agent Fleet → Evidence**)
   lists the bundle. **Download** saves it; the page shows its SHA-256.
   On the device nothing visible changes.

### Revoke

Top right **Revoke device** → reason → type the host name → **Revoke
device**. The dialog reports certificates revoked and commands closed. The
agent's next calls are refused (its window logs errors); the device shows
**revoked**. **Release isolation first** if it is isolated. A revoked device
can only come back by uninstalling the agent with purge (or deleting
`C:\siq-test\agent-state`) and enrolling again as a new device.

## 7. Stop, start again, reset

| Command (PowerShell, in `SecurityIQ`) | Does |
| --- | --- |
| `powershell -ExecutionPolicy Bypass -File scripts\local-pilot.ps1 status` | containers, readiness, enrolled devices |
| `... local-pilot.ps1 down` | stops everything; data, keys and enrolled devices are kept |
| `... local-pilot.ps1 up` | starts again (same keys: enrolled agents reconnect by themselves) |
| `... local-pilot.ps1 token` | a new enrolment token |
| `... local-pilot.ps1 reset` | deletes **everything** (database, uploads, keys, CAs); every agent must be removed (`-Uninstall -PurgeState`, or delete its `--state` folder) and enrolled again |

Stop the test agents on the VMs with Ctrl+C (or `install-agent.ps1 -Uninstall -PurgeState`).

## 8. Troubleshooting

| Symptom | Fix |
| --- | --- |
| `Docker Desktop is not running` | Start Docker Desktop; wait for **Engine running**. |
| `running scripts is disabled on this system` | Use the full command with `-ExecutionPolicy Bypass` as shown. |
| `up` fails while building | Check the internet connection (images are downloaded the first time), then run `up` again. |
| A port is already in use (8000, 3100 or 8443) | Stop the other program, or choose others: `$env:SIQ_WEB_PORT='3200'; $env:SIQ_API_PORT='8100'; $env:SIQ_PROXY_PORT='9443'` before `up` (use the same values for every later command). |
| `Pool overlaps with other one on this host` or the subnet clashes with your network | `$env:SIQ_PILOT_SUBNET='172.31.77.0/24'; $env:SIQ_PROXY_IP='172.31.77.10'` before `up`. |
| The VM does not enrol: `connection refused` / timeout | From the VM: `Test-NetConnection <this machine's IP> -Port 8443`. Allow Docker through Windows Firewall for private networks; put the VM network in bridged mode, or set `$env:SIQ_PILOT_HOSTS='<the address the VM can reach>'` and run `up` again (it reissues the certificate and policy). |
| The agent says `certificate is valid for …, not …` | The address in `--server` is not in the certificate: set `SIQ_PILOT_HOSTS` to it and run `up` again. |
| The agent says the token is invalid or used up | `local-pilot.ps1 token` and use the new token. |
| Device stays **degraded** for prevent | Wait 5 minutes, or run `up` again (publishes a new policy version). |
| **Execute** says gates are blocked by `identity_confidence` | The device has not sent its first posture report yet: wait a minute and press **Gates** again. |
| Execute says "approved but NOT enforced" | The agent's last heartbeat is too old or `respond` is not healthy: check the device is online. |
| The console shows an empty page or "Could not load" | Sign out and in again (sign-ins last 12 hours); check `status`. |
| A VM stays isolated and the console is unreachable from it | Release it from the console. If the agent was revoked or removed first, run the break-glass from the agent kit on the VM, as administrator/root: `release-isolation-breakglass.ps1` (Windows) or `release-isolation-breakglass.sh` (Linux). |
| Anything else | `local-pilot.ps1 status`, then `docker compose -f deploy\local-pilot\docker-compose.yml logs security-api agentproxy` and send the output. |

## What is inside (for developers)

- `docker-compose.yml`: `local-pilot-init` (keys, CAs and passwords into
  `.state`, by `agentproxy pilot-init`), `postgres`, `migrate` (migrations,
  application-role password, seed, the two pilot users), `security-api`
  (development mode, dev file command key and device CA, filesystem
  storage, `INGEST_V1_AGENT_REPORT_ENABLED=false`, client certificates
  required, trusted proxy = the proxy's fixed address), `security-web`,
  `agentproxy` (mTLS front end, `agent/securityiq-agent/cmd/agentproxy`,
  the HAProxy rules of `docs/agent/DEPLOY-SERVER.md` section 5) and
  `pilot-setup` (token, YARA test set, pilot policy; `node/setup.mjs`).
  Neo4j is not needed (`GRAPH_PROJECTION_ENABLED=false`).
- Dev-only switch added for this stack: `AGENT_DEV_ASSUMED_IDENTITY`
  (`services/security-api/src/modules/agent-control/wire/dev-identity.ts`);
  inert with `NODE_ENV=production`, the API refuses to start with it there,
  and readiness reports it as an error.
- `ci/e2e.mjs` is the proof run by `.github/workflows/local-pilot.yml`.
- Event pipeline (decision 17, `docs/agent/EVENT-PIPELINE.md`): `pipeline-init`
  (tokens, NATS configuration and ClickHouse users into `.state/pipeline`, by
  `ingest pilot-init`), `nats` (JetStream, 256 MB), `clickhouse` (1 GB, the
  passwordless default user removed) and `ingest` (`services/ingest`). The API
  runs with `AGENT_EVENT_STORE=pipeline`: agent telemetry goes through the
  ingest service and NATS into ClickHouse, and the device timeline, hunting
  and investigation views read it there. To run the old way (everything in
  PostgreSQL), start with `SIQ_EVENT_STORE=postgres scripts/local-pilot.sh up`.
  Status: `GET http://127.0.0.1:8000/api/v1/event-pipeline/status`.

## Private access and web filtering (decision 14)

The compose profile `access` adds an access gateway (`accessgw`, from the
agentproxy image) on the pilot network and on an `internal` network, and a
harmless internal app (`app.siq-internal.test`: HTTP 8080, TCP echo 7000, `ci/access-app.mjs`)
on the internal network only. The CI end-to-end test creates the gateway in
the console API (Access → Gateways), starts the profile with the one-time
registration code and single-use enrolment token, and publishes the agent
`access` and `webfilter` sections (Access → Policy → Publish). By hand:

```bash
SIQ_GATEWAY_TOKEN=<token> SIQ_GATEWAY_CODE=<code> SIQ_GATEWAY_NAMES=<this machine's address> \
  docker compose -f deploy/local-pilot/docker-compose.yml --profile access up -d access-app access-gateway
```

Agents then reach the app only through their local proxy
(`curl --socks5-hostname 127.0.0.1:1080 http://app.siq-internal.test:8080/`).
Design: `docs/agent/ZTNA-SWG-DESIGN.md`.

## Device control (decision 14, batch F1)

Console → **Device Control**. Save a policy (for example *USB storage:
block*), then **Publish** to the device group: publishing sends each device
a signed `APPLY_DEVICE_CONTROL`, and only that command makes the agent
enforce. On a Windows or Linux VM, plug in a USB stick: it appears under
*Devices* and *Blocks*. Request a temporary exception under *Exceptions*;
a second user (pilot-approver) approves it, then *Send to endpoint*. The
endpoint ends it at the expiry by itself. *Break glass* on the *Devices* tab
removes all enforcement from one endpoint. On macOS a blocked disk is
ejected only after it mounts (no pre-mount block).

The CI end-to-end test does not use a real USB device: it builds the agent
with the `devctlfixture` tag and feeds it simulated devices through
`SECURITYIQ_DEVCTL_FIXTURE` (the agents the pilot hands out are built
without that tag and ignore the variable). Design: `docs/agent/DEVICE-CONTROL.md`.

## Configuration enforcement (decision 14, batch F3)

Console: **Configuration**. Design: `docs/agent/CONFIG-ENFORCEMENT.md`.

1. **Baselines:** choose catalogue items, a mode for each and its bounded
   parameters. Editing needs `config:write` (pilot-admin).
2. **Assignments:** assign the baseline to the device group `local-pilot`.
   The agent receives a signed `APPLY_CONFIG_BASELINE`. It checks each
   change with its posture check, and puts the old value back if the check
   does not pass.
3. **Compliance:** an item is compliant only after the agent's post-check
   passed.
4. **Drift:** in the pilot policy, `config.drift_check_seconds` is 30.
   Items in `enforce_continuous` mode are re-applied within about that time.
5. **Revert:** a reason is required. It restores the values the agent found
   before its first change.

Items marked high impact (lockout policy, LSA protection, RDP NLA, sshd
root login and passwords) are never sent directly. Propose them from the
device view as a response action. pilot-approver approves them, as for
isolation.

The CI end-to-end test (`ci/e2e.mjs`) proves this on the Linux agent. It
uses `linux.sysctl.send_redirects`, a per-network-namespace setting, so the
runner itself is not changed: apply and check, re-enforce after a drift,
then revert to the original value.

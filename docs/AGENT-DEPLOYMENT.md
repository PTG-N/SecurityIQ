# Running the Agent on a New Laptop or Desktop

First-time install, and how to check the resulting scores.

Everything the agent does on a device is **read-only**. It discovers security
posture, validates rules against it, and reports. It never changes security
configuration — remediation is delegated to AWX.

---

## 0. Before you touch a laptop

The server must be reachable **from the device**, on a real hostname or IP.
`localhost:8000` only works on the machine running the API.

```bash
# from the target laptop — this must succeed first
curl https://securityiq.corp.example/health
```

You also need an **enrolment token**. In development it is the shared
`AGENT_ENROLMENT_SECRET` in `.env`. For production, issue a per-device,
single-use token from your MDM at install time — a shared secret that reaches
1,000 desktops is a shared secret that leaks.

---

## 1. Build the binaries (once, on a build machine)

```bash
./scripts/build-agent.sh
```

Produces `dist/agent/` with binaries for macOS (Intel + Apple Silicon), Linux
(x86-64 + ARM), Windows x64, plus `SHA256SUMS`. No Go toolchain needed — it
builds in Docker.

> **macOS signing is not optional.** Apple Silicon **refuses to execute an
> unsigned arm64 binary** — the process is SIGKILLed at exec with no useful
> error message. The build script ad-hoc signs automatically, which is enough
> for internal testing. **For fleet distribution you need a Developer ID
> certificate and notarization**, or every Mac will quarantine the download:
>
> ```bash
> APPLE_SIGNING_IDENTITY="Developer ID Application: PeopleTech Group (TEAMID)" ./scripts/build-agent.sh
> ```

---

## 2. Install on a device

### macOS / Linux

```bash
sudo ./scripts/install-agent.sh --server https://securityiq.corp.example --token <ENROLMENT_TOKEN>
```

This installs to `/usr/local/bin`, writes config to `/etc/securityiq/`, enrols
the device, and registers a service (**launchd** on macOS, **systemd** on
Linux) that survives reboot. The systemd unit runs with `ProtectSystem=strict`
and a read-only home — the agent's read-only nature is enforced by the OS, not
just promised.

Add `--no-service` to install without the background service.

### Windows

From an **elevated** PowerShell prompt:

```powershell
.\scripts\install-agent.ps1 -Server https://securityiq.corp.example -Token <ENROLMENT_TOKEN>
```

Installs to `Program Files\SecurityIQ`, locks the directory ACL so a standard
user cannot replace the binary the service runs, enrols, and registers the
`SecurityIQAgent` service with restart-on-failure.

> This script has **not been executed on Windows** during development — no
> Windows host was available. Test it on one machine before any fleet rollout.

### Fleet deployment

Do not run these by hand on 1,000 desktops. Push through what you already have:

| Platform | Mechanism |
|---|---|
| Windows | GPO **Startup Script** (not Software Installation — that path does not cleanly pass enrolment parameters), or Intune |
| macOS | Jamf policy or Intune, with the notarized binary |
| Linux | An Ansible playbook — AWX is already reaching these hosts |

Enrol in **waves** (pilot 25–50 → ~200 → the rest). Enrolling 1,000 devices at
once floods the registration path, and the agent jitters its own wake-ups by
±20% for the same reason.

---

## 3. What happens on first run

```
1. Generate an Ed25519 keypair; derive a stable device id from the public key
     → a renamed laptop keeps ONE identity
2. Enrol: send device id + public key + one-time token
     → server binds the key to the device; the token is burned
3. Collect posture: 10 fact tables (encryption, firewall, EDR, integrity,
   patch, screen lock, MDM, local admins, listening ports, system info)
4. Validate the signed rule bundle against those facts
5. Spool the report to disk, then deliver
     → survives a week offline; delivers on reconnect
```

Two loops thereafter: a **fast loop** (~5 min) draining the spool, and a
**slow loop** (~1 h) doing a full sweep. Both jittered.

---

## 4. Checking the scores

### From the laptop itself

```bash
securityiq-agent status --config /etc/securityiq/config.json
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
securityiq-agent validate --rules /etc/securityiq/rules.json   # local pass/fail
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

## 5. Reading the score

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

## 6. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `killed` / exit 137 on macOS | Unsigned arm64 binary | Re-run `scripts/build-agent.sh` on a Mac, or sign: `codesign --force --sign - <binary>` |
| `enrolment refused` | Wrong or already-used token | Check `AGENT_ENROLMENT_SECRET`; issue a fresh token |
| `Device key mismatch` | Device id already enrolled with a different key | State dir was wiped. Remove the stale `device_agent` row, or restore the state dir |
| `could not reach the server` | Network, DNS or TLS | `curl $SERVER/health` from the device |
| `no rule bundle loaded` on `run` | Bundle missing | Pass `--rules`, or fetch from `$SERVER/api/v1/rules/bundle` |
| Reports queue but never deliver | Server unreachable | Expected offline behaviour. Check `queued` in `status`; they flush on reconnect |
| Device shows silent in console | Agent stopped | `launchctl list \| grep securityiq` · `systemctl status securityiq-agent` · `Get-Service SecurityIQAgent` |

---

## 7. Known limitations

- **No installer packages yet.** MSI, PKG and DEB/RPM are not built — the
  scripts install from a raw binary. Build proper packages before fleet rollout.
- **The Windows script is untested** on an actual Windows host.
- **Software-held keys.** The agent generates an Ed25519 key on disk. Sealing it
  in a TPM/Secure Enclave is what moves verification strength from 55 to 95.
- **Shared enrolment token in development.** Production needs per-device,
  single-use tokens issued by the MDM.
- **Assume a local admin can stop the agent.** There is no OS-enforced
  anti-tamper (that needs Windows PPL/ELAM or an Apple entitlement). The
  defence is detection: a missed heartbeat marks the device silent, and that is
  a finding rather than an outage.

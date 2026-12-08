# SecurityIQ Deployment

How SecurityIQ sits alongside the PTG open-source security stack for a
1,000-endpoint estate of mixed Windows and Linux systems.

Derived from **PTG SecurityIQ Strategy §2 (Solution Architecture)** and
**§3 (Technical Architecture)**.

---

## 1. Where SecurityIQ fits

The strategy consolidates three functions onto a single on-premise server:
EDR/SIEM (Wazuh), vulnerability scanning (GVM) and patch/config (AWX). Each
endpoint is reached either by the Wazuh agent (push) or agentlessly over SSH /
WinRM (pull).

SecurityIQ is the **Phase-2 aggregation layer** §2.1 anticipates — a unified
console and correlation engine reading all three via API.

```
        ┌──────────────────────────────────────────────────────────┐
        │  1,000 endpoints — Windows desktops, Linux workstations,  │
        │  Linux servers                                            │
        └───┬───────────────────┬──────────────────┬───────────────┘
            │ push              │ pull             │ pull
            │ TCP 1514/1515     │ SSH 22           │ SSH 22
            │                   │ WinRM 5985/5986  │ WinRM 5985/5986
        ┌───▼──────────┐  ┌─────▼────────┐  ┌──────▼───────┐
        │ Wazuh        │  │ OpenVAS/GVM  │  │ Ansible AWX  │
        │ manager      │  │ scanner      │  │ controller   │
        │ + indexer    │  │              │  │              │
        └───┬──────────┘  └─────┬────────┘  └──────┬───────┘
            │ API 55000         │ GMP 9390         │ HTTPS 443
            └───────────────┬───┴──────────────────┘
                            │  read-only connectors
                  ┌─────────▼──────────────────────────┐
                  │          SecurityIQ                │
                  │  identity resolution · scoring ·   │
                  │  AI-agent governance · decision    │
                  │  gates · unified RBAC · audit      │
                  └─────────┬──────────────────────────┘
                            │ governed remediation
                            │ (allow-listed job templates only)
                            └──────► AWX ──► endpoints
```

**SecurityIQ never reaches an endpoint directly.** Remediation is delegated to
AWX, which already holds the credentials, the maintenance windows and the run
history. That separation is what keeps the platform from becoming a fleet-wide
remote-execution capability.

---

## 2. Server sizing

§3.1 sizes the single-server design for the three tools. SecurityIQ adds a
fourth workload; these are its own requirements, **in addition** to the
strategy's figures.

| Component | SecurityIQ requirement | Note |
|---|---|---|
| CPU | 4 vCPU | API, web and workers. Scoring is arithmetic, not ML — it is cheap. |
| RAM | 8 GB | Node heap plus connection pools. |
| PostgreSQL | 8 GB RAM, 500 GB SSD | Sized for 90-day evidence retention across 1,000 endpoints. |
| Neo4j | 4 GB heap, 100 GB SSD | Derived and rebuildable — no backup strictly required. |
| OS | Ubuntu 24.04 LTS or RHEL 9 | Matches the strategy's platform choice. |

> **Recommendation.** The strategy already notes the single-server design "sits
> at the upper edge of what's comfortable" and that beyond ~1,000–1,500 agents
> the indexer should move to its own node. Do **not** co-locate SecurityIQ and
> its PostgreSQL instance on that same box. Put SecurityIQ on a second host —
> it needs far less than the Wazuh indexer, and co-locating means one hardware
> failure takes out both the detection stack and the console you would use to
> understand the outage.

---

## 3. Network prerequisites

Extending §3.2 with the SecurityIQ flows.

| Flow | Port / Protocol | Direction |
|---|---|---|
| Wazuh agent → manager | TCP 1514 (data), 1515 (enrolment) | Endpoint → Wazuh |
| GVM authenticated scan | TCP 22 (SSH), 5985/5986 (WinRM) | GVM → Endpoint |
| Ansible AWX | TCP 22 (SSH), 5985/5986 (WinRM) | AWX → Endpoint |
| **SecurityIQ → Wazuh API** | **TCP 55000 (HTTPS)** | **SecurityIQ → Wazuh** |
| **SecurityIQ → GVM** | **TCP 9390 (GMP) or 443** | **SecurityIQ → GVM** |
| **SecurityIQ → AWX** | **TCP 443** | **SecurityIQ → AWX** |
| **Browser → SecurityIQ web** | **TCP 3100 (443 behind TLS)** | **User → SecurityIQ** |
| **SecurityIQ agent → API** | **TCP 8000 (443 behind TLS)** | **Endpoint → SecurityIQ** |

WinRM is off by default on Windows and is the one non-trivial prerequisite
across 1,000 desktops — push it via GPO, and scope the firewall rule to the
Ansible controller and GVM scanner IPs only, never broadly.

---

## 4. Security and resilience

§3.3 sets the baseline. SecurityIQ adds:

- **Non-owner database role.** The application connects as `securityiq_app`,
  which does not own the tables, so `FORCE ROW LEVEL SECURITY` actually binds.
  `GET /health` reports `rlsForced` — treat `false` as an outage.
- **Append-only audit.** `UPDATE` and `DELETE` are revoked on `audit_log` at the
  database level, and records are hash-chained so removal or alteration is
  detectable.
- **Least-privilege connectors.** Wazuh and GVM accounts are read-only. The AWX
  token may launch only allow-listed job templates, scoped with `limit` to a
  single host.
- **TLS everywhere, RBAC per tool from day one.** SecurityIQ's capability model
  sits above Wazuh RBAC and AWX RBAC; it does not remove the need to configure
  them, and shared admin credentials remain prohibited.
- **Nightly backup** of the SecurityIQ PostgreSQL database alongside the Wazuh
  config, GVM scan policies and AWX playbooks. Neo4j is excluded deliberately —
  it rebuilds from the outbox.

---

## 5. Data flow: Access → Capture → Process → Output

§3.4 defines four stages per tool. SecurityIQ is the fifth column.

| Stage | Wazuh | GVM | AWX | **SecurityIQ** |
|---|---|---|---|---|
| **Access** | Agent pushes (1514/1515) | Server pulls (SSH/WinRM) | Controller pulls (SSH/WinRM) | **Pulls all three by API on a schedule** |
| **Capture** | Logs, FIM hashes, syscollector | NVT probe results, CVE checks | Job logs, per-host pass/fail | **Canonical observations mapped to one fact model** |
| **Process** | Decode → rule → ATT&CK tag → alert | CVE match → CVSS → dedupe | Compare desired vs actual → apply | **Identity resolution → confidence → rule validation → composite risk → decision gates** |
| **Output** | Wazuh Dashboard, webhook | GVM report, PDF/CSV | AWX job history | **Unified console, KPI scorecard, audit trail, governed remediation request** |

The value SecurityIQ adds is entirely in the Process column: no single tool can
combine EDR behaviour, scan findings, patch state and business context onto one
identity — which is precisely the correlation §1.2 flags as missing from the
open-source substitute for ZDX.

---

## 6. Rollout sequence

Mirrors the strategy's own phased enrolment so the two do not compete for
change windows.

| Wave | Endpoints | SecurityIQ action |
|---|---|---|
| Pilot | 25–50 | Connect Wazuh read-only. Confirm identity resolution and confidence scoring against a known-good set. |
| Wave 1 | ~200 | Add GVM. Ship posture rules in **shadow** only — measure false-positive rate before anything is actionable. |
| Wave 2 | ~800 | Add AWX read-only. Promote rules that cleared shadow. Enable risk cases and SLA clocks. |
| Phase 2 | full estate | Enable governed remediation through allow-listed AWX job templates, behind the eight decision gates. |

Enrolling all 1,000 agents at once risks flooding the Wazuh registration queue —
SecurityIQ inherits the same batching discipline, and its own agent jitters
every wake-up by ±20% for the same reason.

---

## 7. Capability gaps to carry forward

§1 is honest about what open source does not cover. These are tracked in the
platform as first-class records (**Compliance → Coverage map**) rather than
buried in a migration document, because a gap that is not visible becomes a
surprise during an incident.

| Gap | Status | What SecurityIQ does about it |
|---|---|---|
| 24×7 managed threat hunting (Falcon OverWatch) | Staffing model, not a tooling gap | Reduces the analyst load it would otherwise require: prioritisation, explanation and SLA tracking |
| Global cloud web proxy / DLP parity (Zscaler) | Accepted trade-off | Correlates what the self-hosted proxy does see onto endpoint identity |
| Browser isolation | **Genuine gap — no credible substitute** | Nothing. This is surfaced explicitly as an unmitigated exposure |


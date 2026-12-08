# SecurityIQ — EDR Capability Gap Analysis (Phase 1)

**Baseline date:** 2026-08-24
**Method:** each capability measured against the code actually present in the
repository (see `existing-security-iq-analysis.md`), not against the roadmap.

**Scoring scale (0–5).** 0 = absent · 1 = token · 2 = partial · 3 = workable ·
4 = strong, production-usable · 5 = best-in-class commercial parity.
**No capability in this document is scored 5.** Parity with CrowdStrike Falcon is
not claimed anywhere.

---

## A–R capability matrix

| # | Capability | Current implementation | Existing component | Missing functionality | Recommended implementation | Open-source tool | Difficulty | Risk of breaking existing |
|---|---|---|---|---|---|---|---|---|
| **A** | Endpoint visibility | Endpoint identity with scored, explained confidence; Wazuh syscollector hardware/OS/packages/ports; Go agent posture | `identity`, `endpoint` entity, `WazuhConnector.collect()` | Live "ask the box now" query; agent-detail/status API surface | Add Wazuh agent-inventory methods + osquery/Fleet live query | Wazuh, osquery/Fleet | Low | **None** — additive |
| **B** | EDR telemetry | `process_event`, `session_event`, `connection_event`, `security_event` (append-only) | `detection`, `ingest`, `connectors` | Streamed (vs sampled) process events; registry telemetry | Widen ingest; add `registry_key`/`registry_value` columns; consume Wazuh alert stream | Wazuh (Sysmon/auditd) | Medium | Low — new nullable columns |
| **C** | Threat detection | Deterministic rule engine, MITRE-tagged, shadow→active lifecycle, confidence≠risk | `detection.engine.ts`, `rules` | Wazuh's own rule verdicts not ingested as detections; no rootcheck | Normalize Wazuh alerts → `Alert`/`SecurityEvent`; add rootcheck collection | Wazuh rulesets | Low | **None** — additive |
| **D** | Threat hunting | Structured multi-domain search with `notApplicable` honesty, facets, asset pivot | `hunting` | Live hunting on the endpoint (osquery/VQL) | Add approved-query catalogue executed via Fleet/Velociraptor | osquery, Velociraptor | Medium | **None** — new module |
| **E** | Incident investigation | Cross-vendor unified timeline, multi-source corroboration | `correlation` | Single detection→full-context incident view; UI absent | Add incident-view service composing existing sources; build UI | (composition only) | Low | **None** |
| **F** | Live response | **Absent** | — | Everything | Velociraptor collections + osquery queries, RBAC + audit gated, closed query set | Velociraptor, osquery | Medium | **None** — new module |
| **G** | File integrity monitoring | Wazuh `/syscheck` → `file_integrity` facts, landed as evidence | `WazuhConnector.collectFim()` | Not surfaced as first-class events/UI | Normalize FIM → `SecurityEvent` (`eventType: fim_change`) | Wazuh FIM | Low | **None** |
| **H** | Process monitoring | `process_event` + `processTree()` API + `processChain` on detections | `detection` | UI process-tree visualisation; hash/start-time fields | Build process-tree UI; mark unavailable fields explicitly | Wazuh, osquery | Low | **None** |
| **I** | Network monitoring | `connection_event`, listening ports, src/dst IP+port on events, Zscaler web telemetry | `connectors`, `detection` | Per-connection live query | osquery `process_open_sockets` live query | osquery | Low | **None** |
| **J** | Persistence detection | Detection engine has a `persistence` technique category | `techniques.ts` | Startup-item/service/scheduled-task enumeration | osquery approved queries (`startup_items`, `services`, `scheduled_tasks`, `launchd`, `crontab`) | osquery | Low | **None** |
| **K** | MITRE ATT&CK mapping | `mitre_technique` reference table (SELECT-only), per-detection technique+tactic, `attackMatrix()` | `detection`, `mitre_technique` | Sub-technique rollup; Wazuh's own MITRE tags not reused | **Reuse Wazuh mappings** on ingest; add parent-technique rollup | Wazuh, MITRE ATT&CK | Low | **None** |
| **L** | Active response | Eight gates, closed catalogue, approve≠author, AWX dispatch for MDM actions | `response` | **`edr_delegate` actions never dispatch** | Wazuh Active Response as the `edr_delegate` target | Wazuh AR | Medium | **Low** — new branch, honest default preserved |
| **M** | Malware detection | Wazuh rule verdicts only, indirectly | `WazuhConnector.collectAlerts()` | No scanning layer, no verdict model | ClamAV scan results + Wazuh VirusTotal/YARA integration → `malware_scan` + `Alert` | ClamAV, YARA | Medium | **None** — new table |
| **N** | Malware prevention | **Absent** | — | Quarantine/block enforcement | ClamAV quarantine via Wazuh AR; **signature-based only** | ClamAV | Medium | Low |
| **O** | Exploit prevention | **Absent** | — | All of it | **Do not build.** Monitor + report native OS controls | Windows Exploit Guard/ASR, macOS SIP/Gatekeeper, Linux SELinux/AppArmor | Low (monitoring) / **impossible** (implementing) | **None** |
| **P** | Ransomware detection | Detection engine has `ransomware_behavior` category | `techniques.ts` | Mass-file-change FIM correlation; canary files | Correlate FIM burst + process; surface as detection | Wazuh FIM + rules | Medium | Low |
| **Q** | Endpoint isolation | Catalogue entry exists, gated, **never executes** | `action-catalogue.ts` | Execution path | Wazuh AR `firewall-drop` / host-firewall isolation script | Wazuh AR | Medium | Low |
| **R** | Forensic collection | `Evidence` entity with bitemporal authority | `evidence` | No artefact acquisition | Velociraptor artefact collection → `Evidence` | Velociraptor | Medium | **None** |

---

## Coverage scores

### EDR (Falcon Insight comparison)

| Capability | Before | After | Tool | Notes |
|---|---:|---:|---|---|
| Endpoint visibility | 3 | 4 | Wazuh + osquery | Live query added |
| Process telemetry | 3 | 4 | Wazuh + osquery | Still **sampled**, not kernel-streamed |
| File telemetry | 3 | 4 | Wazuh FIM | Real-time FIM available in Wazuh |
| Network telemetry | 3 | 4 | Wazuh + osquery + Zscaler | |
| EDR detection | 3 | 4 | Wazuh + internal engine | Two independent rule sources |
| Threat hunting | 3 | 4 | Velociraptor + osquery | Historic + live |
| Incident investigation | 3 | 4 | Wazuh + Velociraptor | Timeline + artefacts |
| MITRE ATT&CK | 3 | 4 | Wazuh + MITRE | Reused, not reinvented |
| Active response | 2 | 4 | Wazuh AR | EDR actions now execute |
| Endpoint isolation | 1 | 3 | Wazuh AR | Firewall-level, not driver-level |
| Forensic collection | 1 | 4 | Velociraptor | Genuine DFIR |
| **EDR overall** | **≈2.5** | **≈4** | | |

### Next-generation AV / exploit prevention (Falcon Prevent comparison)

| Capability | Before | After | Tool | Notes |
|---|---:|---:|---|---|
| Malware detection | 1 | 3 | ClamAV + Wazuh + YARA | **Signature/rule based** |
| Malware prevention | 0 | 2 | ClamAV + Wazuh AR | Quarantine after detection, not pre-execution |
| Ransomware detection | 1 | 2 | Wazuh FIM correlation | Behavioural *detection*, not prevention |
| Exploit prevention | 0 | 2 | **Native OS controls** | Monitored and reported, not implemented |
| ML-based prevention | 0 | **1** | — | **No open-source substitute** |
| **NGAV overall** | **≈0.5** | **≈2** | | |

---

## The gaps that remain — stated plainly

These are **not** closed by this work and cannot be closed with open-source tooling alone.

1. **No cloud-scale ML prevention model.** CrowdStrike's advantage is a model trained
   on trillions of events across millions of sensors. ClamAV is signature matching.
   YARA is pattern matching. Neither generalises to unseen malware. **Score 1/5.**
2. **No kernel-level exploit mitigation.** SecurityIQ ships no driver and no kernel
   module, by deliberate architectural choice. ROP/heap-spray/CFG-bypass mitigation
   comes only from what the OS already provides.
3. **No pre-execution blocking.** ClamAV's on-access scanner can block on open, but
   there is no ML verdict at process-creation time. Detection is post-hoc.
4. **Process telemetry is sampled, not streamed** — unless Wazuh is fed by Sysmon
   (Windows) or auditd (Linux). A process that starts and exits between sweeps is invisible.
5. **Isolation is firewall-level.** Wazuh Active Response drops traffic via host firewall
   rules. A local administrator can undo it. Falcon's isolation is enforced below that.
6. **Anti-tamper is weak.** A local admin can stop the Wazuh agent. SecurityIQ treats
   agent silence as a tamper signal — the honest mitigation, not an equivalent one.
7. **Behavioural prevention is detection + response, not prevention.** The loop is
   observe → detect → act, with latency measured in seconds-to-minutes, not microseconds.

---

## Honest positioning statement

> SecurityIQ integrates open-source endpoint-security technologies to provide
> substantial EDR, detection, investigation and response capabilities, while
> next-generation ML-based prevention and advanced exploit prevention remain
> partially covered.

**Do not state or imply that SecurityIQ is equivalent to CrowdStrike Falcon.**

# Replacement plan: incumbent function → SecurityIQ

Status at 14 Dec 2026. "Built" means merged and CI-green; real-machine
verification is tracked in STATUS.md.

| Incumbent | Function | SecurityIQ | Status |
| --- | --- | --- | --- |
| Falcon Insight (EDR) | Telemetry, detection, investigation, response | telemetry, prevent, respond, collect | Built |
| Falcon Prevent (NGAV) | Malware prevention | prevent: signatures, YARA subset, archives, hash sets, auto-quarantine | Built. No ML model; no pre-execution block on macOS without ES |
| Falcon Discover | Asset and app inventory | inventory, collect queries | Built |
| Falcon Spotlight | Vulnerability management | CVE matching + network scanner | Built: CVE matching (batch V1: agent inventory vs OSV, NVD, MSRC, KEV) and network scanner (batch V2, docs/agent/SCANNER.md) |
| Falcon Firewall Mgmt | Host firewall policy | — | Planned (batch F) |
| Falcon Device Control | USB and removable media | — | Planned (batch F) |
| Falcon OverWatch | Managed threat hunting | — | People, not software: SOC staffing |
| Zscaler ZPA | Zero-trust app access | agent access client + gateway | **Building (batch Z)** |
| Zscaler ZIA | Web filtering / SWG | agent DNS + SNI filter | **Building (batch Z)** |
| Zscaler ZDX | Digital experience monitoring | — | Planned (batch D) |
| Zscaler Browser Isolation | Remote browser isolation | — | Out of scope for now |
| ManageEngine Endpoint Central | Patch | patch | Built |
| ManageEngine Endpoint Central | Software deployment | software | Built |
| ManageEngine Endpoint Central | Inventory | inventory | Built |
| ManageEngine Endpoint Central | Configuration and compliance | posture rules | Built (read-only checks); enforcement planned (batch F) |
| ManageEngine Endpoint Central | Remote control and assistance | — | Planned (batch D) |

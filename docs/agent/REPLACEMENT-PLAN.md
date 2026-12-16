# Replacement plan: incumbent function → SecurityIQ

Status at 15 Dec 2026. "Built" means merged and CI-green; real-machine
verification is tracked in STATUS.md.

| Incumbent | Function | SecurityIQ | Status |
| --- | --- | --- | --- |
| Falcon Insight (EDR) | Telemetry, detection, investigation, response | telemetry, prevent, respond, collect | Built |
| Falcon Prevent (NGAV) | Malware prevention | prevent: signatures, YARA subset, archives, hash sets, auto-quarantine | Built. No ML model; no pre-execution block on macOS without ES |
| Falcon Discover | Asset and app inventory | inventory, collect queries | Built |
| Falcon Spotlight | Vulnerability management | CVE matching + network scanner | Built: CVE matching (batch V1: agent inventory vs OSV, NVD, MSRC, KEV) and network scanner (batch V2, docs/agent/SCANNER.md) |
| Falcon Firewall Mgmt | Host firewall policy | `firewall` module: rule groups, default inbound action, audit mode, automatic rollback, drift and blocked-connection events; Host Firewall console with two-person rollouts (`HOST-FIREWALL.md`) | Built on `lane/hostfw` (batch F2). Proven on Linux in the local pilot; WFP on a disposable CI runner only; macOS pf not run. IP/CIDR rules only; program rules Windows only |
| Falcon Device Control | USB and removable media | `devicecontrol` module: inventory and events, per-class allow / audit / read-only / block, allow lists and encrypted models, per-group overrides, two-person expiring exceptions, enforced only by signed `APPLY_DEVICE_CONTROL` (`DEVICE-CONTROL.md`) | Built on `lane/devctl` (batch F1). Windows and Linux enforce in user mode; **macOS: monitoring plus eject after mount, no pre-mount block** (needs an Endpoint Security system extension). Local pilot with a simulated device only; no VM run |
| Falcon OverWatch | Managed threat hunting | — | People, not software: SOC staffing |
| Zscaler ZPA | Zero-trust app access | `access` module + `accessgw` gateway, signed per-connection policy (`ZTNA-SWG-DESIGN.md`) | Built on `lane/ztna` (batch Z): direct mode; relay (no inbound port) is phase 2. TCP and proxy-aware clients only; no VM run |
| Zscaler ZIA | Web filtering / SWG | `webfilter` module: DNS filter, signed categories, safe search, optional SNI check | Built on `lane/ztna` (batch Z). No TLS inspection, DLP or CASB; no VM run |
| Zscaler ZIA / ManageEngine | Web, DNS and network-security rules; endpoint DLP; network threat detection | Perimeter and Data Protection consoles (`scope/netdata.md`): web and DNS rules compiled into `webfilter`, ACL decision, RPZ export, host-firewall rules through the firewall rollout; `netdetect` (port scan, beaconing, indicators, unusual ports from connection metadata); `dlp` (typed detectors on removable-media copies and watched folders, counts only, optional user-mode block after the copy) | Built on `lane/netdata` (decision 15). Proven on Linux in the local pilot with a simulated USB stick; no VM. Not an IDS (no packet inspection); DLP does not see browser uploads, email or cloud apps |
| Zscaler ZDX | Digital experience monitoring | `experience` module: device health, network experience, https probes to signed targets (direct or through the access gateway); server score, fleet views, alerts; Experience console (`EXPERIENCE.md`) | Built on `lane/dem` (batch D1). Proven on Linux in the local pilot; Windows and macOS collectors on CI runners only, no VM. No path trace, page-load or call-quality metrics; macOS collects less |
| ManageEngine Endpoint Central | Endpoint performance and experience views | `experience` (as Zscaler ZDX) | Built on `lane/dem` (batch D1), same limits |
| Zscaler Browser Isolation | Remote browser isolation | — | Out of scope for now |
| ManageEngine Endpoint Central | Patch | patch | Built |
| ManageEngine Endpoint Central | Software deployment | software | Built |
| ManageEngine Endpoint Central | Inventory | inventory | Built |
| ManageEngine Endpoint Central | Configuration and compliance | posture rules + `config` module (`CONFIG-ENFORCEMENT.md`) | Built on `lane/cfgenf` (batch F3): enforcement of a fixed catalogue of 30 settings with verify, drift re-apply and revert; GPO/MDM still win; Windows run on a CI VM only, macOS not as root on a Mac, no fleet laptop yet |
| ManageEngine Endpoint Central | Remote control and assistance | `assist` module + relay in `accessgw`: **view-only** screen sharing after the user accepts, always-on-top bar with Stop, outbound TLS 1.3 stream with a pinned certificate, optional second approver, audited (`REMOTE-ASSISTANCE.md`) | **Partial** on `lane/rassist` (batch D2): view only. Remote control (keyboard and mouse) designed, not built: needs an architect decision that does not exist. No remote shell, files or scripts (rule 1). Windows only; macOS and Linux desktops are gaps. Capture, bar and prompt ran on a CI Windows runner; the service-started helper not yet on a real laptop. Local pilot with a fake desktop |
| ManageEngine Device Control Plus | Peripheral and USB control | `devicecontrol` (as Falcon Device Control) | Built on `lane/devctl` (batch F1), same limits; no end-user self-service request portal |

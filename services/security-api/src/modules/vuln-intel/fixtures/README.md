# vuln-intel test fixtures

Small, checked-in feed samples. They follow the public formats exactly but
are trimmed (a few records each) and partly synthetic; never use them as
vulnerability data.

| Path | Format | Content |
| --- | --- | --- |
| `bundle/` | offline bundle (`securityiq.vuln-bundle/v1`) | `manifest.json` with the SHA-256 of every file below |
| `bundle/osv/distros.json` | OSV array | trimmed Ubuntu, Debian and Red Hat records (openssl, bash, glibc), one withdrawn record, one GIT-only range |
| `bundle/nvd/nvdcve-2.0-sample.json` | NVD CVE 2.0 feed | trimmed CVEs with CPE criteria for Firefox, 7-Zip and Chrome, and a rejected CVE |
| `bundle/msrc/2024-Jan.json` | MSRC CVRF (JSON) | trimmed: Windows 11 23H2 / Server 2022 fixed builds, an Office KB |
| `bundle/kev/known_exploited_vulnerabilities.json` | CISA KEV | three entries |
| `ci-bundle/` | offline bundle | ONE synthetic advisory (`SIQ-TEST-2026-0001`) for the synthetic package `siq-vuln-fixture` < 1.0-2 on Ubuntu 22.04/24.04/26.04 and Debian 12/13; the local-pilot CI installs `siq-vuln-fixture 1.0-1` on the runner and expects a finding |

After editing a file, update its `sha256` in the bundle's `manifest.json`
(`sha256sum`); the importer refuses a bundle whose files do not match.

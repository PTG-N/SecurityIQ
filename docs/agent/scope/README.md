# Full scope: the 322 endpoints (decision 15, 16 Dec 2026)

The owner gave the complete list of API endpoints SecurityIQ must offer for
Quest Global internal devices, grouped by the incumbent product they replace
(CrowdStrike Falcon, ManageEngine Endpoint Central, Zscaler). The
"open-source tool" column of that list is ignored: every endpoint is served
from SecurityIQ's own agent and server, with no open-source tool behind it.

`endpoints.tsv` holds one row per unique endpoint (322):

| Column | Meaning |
| --- | --- |
| lane | Which build lane owns it: `detect`, `soc`, `itops`, `vulnmgmt`, `netdata`, `platform` |
| status | `exists` (verify it reads agent data, fix if not), `build`, or `drop` |
| neutral_path_if_renamed | Paths that named an open-source tool get a neutral path; the capability is the same |

Counts: 74 exist, 228 to build, 20 dropped.

## Dropped (20) and why

These were plumbing for an external tool's own console or sync job
(single sign-on proxies to Velociraptor and Greenbone, tool dashboard links,
AWX inventory sync, Wazuh intake statistics, the Zscaler ZIA integration,
Greenbone credentials and target resolution, AWX job templates, Velociraptor
result collection). With no external tool there is nothing for them to do.
Their user-facing capability is covered by the agent-backed endpoints.

## Renamed (neutral paths)

`endpoint-security/clamav/*` becomes `endpoint-security/av/*`,
`sysmon/*` becomes `telemetry-profiles/*` (and the per-device variant
`endpoints/:deviceId/telemetry-profile`), the MalwareBazaar lookup becomes
`integrations/threat-intel/hash-lookup`, Greenbone per-endpoint scans become
`vulnerability/scans/per-endpoint`, Nuclei web scans become
`vulnerability/web-scans`, Trivy becomes `vulnerability/container-images/*`.

## Rules for every lane

- Same rules as CLAUDE.md. No generic execution: "approved query", "custom
  scan", "telemetry profile" and "rule" are typed, bounded data, never a
  query string, script or command line.
- Every endpoint reads SecurityIQ data (agent events, agent-control tables,
  vuln-intel, netscan). No adapters, no proxies, no tool names in pages or
  scripts.
- Additive migrations with forced RLS; existing decision gates unchanged.
- Each endpoint has a controller route with RBAC, a spec, and is listed in
  the local-pilot e2e route check (`deploy/local-pilot/ci/scope-routes.mjs`),
  which fails if a `build`/`exists` endpoint is missing or answers 404/500.

# Open-Source Licence Verification

**Verified:** 2026-08-24
**Question answered:** *are all the libraries open source, and is anything paid?*

**Answer: yes, everything is open source. Nothing requires a paid licence.**
Two items need a caveat rather than a clean "yes" — both are called out in §3.

---

## 1. npm dependencies — automated scan

Every package in the installed tree was scanned by reading its `package.json`
`license` field.

**825 packages scanned. Zero copyleft. Zero commercial. Zero proprietary.**

| Licence | Packages |
|---|---:|
| MIT | 676 |
| ISC | 69 |
| BSD-3-Clause | 25 |
| Apache-2.0 | 22 |
| BSD-2-Clause | 15 |
| BlueOak-1.0.0 | 4 |
| Unlicense / 0BSD / CC0 | 5 |
| MIT AND ISC / MIT AND BSD-3-Clause | 2 |
| Python-2.0 | 1 |
| CC-BY-4.0 | 1 |
| No field set | 3 |
| Template placeholders (not real packages) | 2 |

**Searched for and found NONE of:** GPL, AGPL, LGPL, SSPL, BUSL, Commons Clause,
Elastic License, CC-BY-NC, "Proprietary", "Commercial".

### The 43 direct dependencies

All MIT except four Apache-2.0 (`neo4j-driver`, `reflect-metadata`, `rxjs`,
`typescript`). Both are permissive OSI-approved licences that allow commercial
use, modification and redistribution with no fee and no copyleft obligation.

### The six packages without a plain MIT/BSD field

| Package | Status |
|---|---|
| `pause`, `spawn-command` | No `license` field set; both are MIT in their repositories. Transitive, tiny, benign. |
| `@vercel/og` | Vendored **inside** Next.js's own compiled bundle; covered by Next.js's MIT licence. |
| `<%= name %>` ×2 | **Not packages.** Scaffolding template files inside `@nestjs/schematics` containing literal EJS placeholders. |
| `caniuse-lite` | **CC-BY-4.0** — a browser-support *database*, not code. Permissive; requires attribution only. Ships with every `autoprefixer`/`browserslist` install. |

**None of these creates a licensing obligation or a cost.**

---

## 2. Dependencies added by this endpoint-security work

**Zero.**

No npm package was added. The ClamAV connector speaks the clamd TCP protocol
using Node's built-in `net` module rather than pulling in a client library —
which is both one fewer dependency and one fewer supply-chain surface.

---

## 3. External services — licences, and the two caveats

These run as separate services reached over network APIs. **SecurityIQ links
none of them into its own process**, so their copyleft terms govern those
services, not SecurityIQ's code.

| Service | Licence | Cost | Notes |
|---|---|---|---|
| **Wazuh** (manager, agent) | **GPLv2** | Free | Copyleft applies to Wazuh itself. SecurityIQ calls its REST API over the network — no linking, no derivative work. |
| **Wazuh indexer / dashboard** | Apache-2.0 | Free | OpenSearch-derived. |
| **Velociraptor** | **AGPLv3** | Free | ⚠️ **Caveat 1 — see below.** |
| **osquery** | Apache-2.0 | Free | Linux Foundation project. |
| **Fleet** | **MIT** (core) | Free tier | ⚠️ **Caveat 2 — see below.** |
| **ClamAV** | GPLv2 | Free | Signature database (`freshclam`) is also free. |
| **PostgreSQL** | PostgreSQL Licence | Free | Already in use. |
| **Neo4j Community** | GPLv3 | Free | Already in use. Neo4j *Enterprise* is commercial and is **not** used. |
| **MITRE ATT&CK** | Terms of Use — free, attribution required | Free | Reference data only. |

### ⚠️ Caveat 1 — Velociraptor is AGPLv3

AGPL's network clause is the one that catches people out: it obliges anyone who
**modifies Velociraptor and offers it over a network** to publish those
modifications.

**This does not affect SecurityIQ**, because SecurityIQ:
- does not modify Velociraptor,
- does not redistribute it,
- does not link it into its own process,
- only calls its API as a client over the network.

Using an AGPL service as an API client does not make the client AGPL. If your
organisation later forks Velociraptor, that fork carries the obligation — worth
knowing before someone patches it.

### ⚠️ Caveat 2 — Fleet has a paid tier

Fleet's core is MIT and free. **Fleet Premium** is a paid tier under a separate
licence.

**SecurityIQ uses only free-tier endpoints:**
- `GET /api/v1/fleet/hosts` — host inventory
- `GET /api/v1/fleet/hosts/count` — health probe
- `POST /api/v1/fleet/queries/run` — live query

No Premium feature is called, and Fleet is **optional** in any case — SecurityIQ
runs fully on Wazuh without it.

---

## 4. What is deliberately NOT used

| Not used | Why |
|---|---|
| CrowdStrike Falcon | Commercial. It is the *comparison*, never a dependency. |
| Neo4j Enterprise | Commercial. Community edition is used instead. |
| Elasticsearch (Elastic Licence / SSPL) | Non-free terms. The Wazuh indexer (Apache-2.0, OpenSearch-derived) is used instead. |
| Splunk, Carbon Black, SentinelOne, Tanium | Commercial. |
| Fleet Premium | Paid tier. Only free-tier endpoints are called. |
| VirusTotal API (paid tier) | The free tier is rate-limited; SecurityIQ does not require it. Wazuh may be configured with it independently. |

---

## 5. Reproducing this check

```bash
npx license-checker --summary
```

```bash
npx license-checker --failOn "GPL;AGPL;LGPL;SSPL;BUSL;UNLICENSED"
```

Adding the second command to CI would keep this property true rather than merely
true today. It is not wired in, because adding a CI gate was outside the scope
of this work — but it is the right next step.

---

## Conclusion

**Every library is open source under a permissive licence. Nothing is paid.**
The endpoint-security work added **no new dependency of any kind**. The only two
points needing attention are the AGPL boundary around Velociraptor (which
SecurityIQ stays clearly on the right side of) and Fleet's optional paid tier
(which SecurityIQ does not call).

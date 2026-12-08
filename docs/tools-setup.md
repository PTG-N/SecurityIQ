# Making Wazuh, Greenbone and AWX available

How to get the three anchor tools from **unreachable** to **healthy** in the
Integration health panel, with working *Open Dashboard* links.

---

## Why they show "unreachable" today

`.env` points the three connectors at mock endpoints that nothing is serving:

```
WAZUH_API_URL=http://localhost:8010     ← nothing listening
GVM_API_URL=http://localhost:8011       ← nothing listening
AWX_API_URL=http://localhost:8012       ← nothing listening
```

`BaseConnector.health()` never throws, so the console correctly reports
`unreachable: fetch failed` rather than failing. Nothing is broken — the tools
simply are not running.

---

## TL;DR

```bash
npm run tools:up
```

```bash
npm run tools:status
```

Then apply the `.env` block in §4 and restart the API. Expect **~15 minutes**
before Wazuh is healthy and **20–60 minutes** before Greenbone finishes its
first feed sync.

---

## 1. Resource requirements — read this first

| Tool | Containers | Memory |
|---|---:|---:|
| Wazuh (indexer + manager + dashboard) | 3 | ~2.8 GB |
| Greenbone / OpenVAS | ~15 (most exit after import) | ~2.5 GB |
| AWX | 4 | ~2.5 GB |
| **All three** | | **~7.8 GB** |

Docker Desktop on this machine is allocated **7.75 GB**, and roughly 1.8 GB is
already used by other projects' containers.

**Wazuh + Greenbone fit. Adding AWX does not.** Raise the allocation before
attempting all three:

> Docker Desktop → Settings → Resources → Memory → **12 GB** → Apply & restart

The host has 24 GB, so 12 GB is comfortable.

---

## 2. Start the tools

```bash
npm run tools:up
```

This starts:

- **Wazuh** from `docker-compose.tools.yml` — indexer, manager, dashboard
- **Greenbone** from `greenbone/compose.yaml` + `compose.adapter.yaml`, which
  already existed and is complete

Check progress at any time:

```bash
npm run tools:status
```

It probes the endpoints SecurityIQ actually calls, not just whether containers
are up, and prints what the API currently reports for each integration.

### What "first start" really means

| | |
|---|---|
| Wazuh indexer | ~2 min |
| Wazuh manager | ~3 min (API on :55000) |
| Wazuh dashboard | ~4 min |
| **Greenbone feed sync** | **20–60 min** |

Greenbone reports unhealthy until its vulnerability feed finishes importing.
That is expected on a cold volume and only happens once — the data persists in
named volumes.

---

## 3. Wazuh TLS — do NOT disable verification

The Wazuh manager API serves HTTPS on :55000 with a self-signed certificate.
`BaseConnector.fetchJson()` already handles this correctly and refuses to
proceed without a CA:

> `Wazuh TLS CA is not configured. Set NODE_EXTRA_CA_CERTS.`

Export the CA the manager generated and point Node at it:

```bash
docker cp securityiq-wazuh-manager:/var/ossec/api/configuration/ssl/server.crt ./wazuh-api-server.crt
```

```bash
export NODE_EXTRA_CA_CERTS="$(pwd)/wazuh-api-server.crt"
```

**Do not set `NODE_TLS_REJECT_UNAUTHORIZED=0`.** It disables certificate
verification process-wide, for every outbound request the API makes — including
the OpenZiti connector, whose TLS default was deliberately hardened. A private
CA is the correct answer to a self-signed certificate; turning verification off
is not.

---

## 4. Point the connectors at the real tools

Replace the mock endpoints in `.env`:

```bash
# ─── Wazuh ───────────────────────────────────────────────────────────────
WAZUH_API_URL=https://localhost:55000
WAZUH_API_USER=wazuh-wui
WAZUH_API_PASSWORD=MyS3cr37P450r.*-
# Alert ingestion only. Without it, inventory, FIM, SCA and vulnerabilities
# still land; alerts are skipped rather than fabricated.
WAZUH_INDEXER_URL=http://localhost:9200

# ─── Greenbone / OpenVAS ─────────────────────────────────────────────────
# When GREENBONE_ADAPTER_URL is set, ConnectorsService selects
# GreenboneAdapterConnector over the raw GMP GvmConnector. The adapter speaks
# plain HTTP on 18081, so there is no TLS problem here.
GREENBONE_ADAPTER_URL=http://localhost:18081
GVM_API_URL=https://localhost:9392
GVM_USERNAME=admin
GVM_PASSWORD=admin
```

The Wazuh credentials above are the vendor's documented development defaults and
match `docker-compose.tools.yml`. Change both together for anything shared.

Restart the API so it re-reads the environment:

```bash
NODE_EXTRA_CA_CERTS="$(pwd)/wazuh-api-server.crt" npm run dev
```

---

## 5. AWX — the honest position

**AWX no longer supports Docker Compose.** The project moved to
`awx-operator` on Kubernetes, and the old compose installer was removed
upstream. Anything you find that runs AWX under plain compose is community-
maintained and unsupported.

Three realistic options:

### a. Run AWX properly on a local Kubernetes (recommended if you need it)

```bash
brew install kind kubectl
```

```bash
kind create cluster --name awx
```

```bash
kubectl apply -k "github.com/ansible/awx-operator/config/default?ref=2.19.1"
```

Then apply an `AWX` custom resource and port-forward its service. Budget
~30 minutes and ~4 GB — this does not fit alongside Wazuh and Greenbone at the
current Docker allocation.

### b. Leave AWX unconfigured

The connector reports `not_configured` and names the missing variables. Nothing
breaks: the response module treats `mdm_delegate` actions as recommendations
rather than claiming they were enforced. This is the honest default and is
fine for demonstrating everything except live remediation.

### c. Point at an existing AWX

If your organisation already runs AWX, no local containers are needed:

```bash
AWX_API_URL=https://awx.corp.internal
AWX_TOKEN=<oauth2 token for a read + scoped-execute service account>
AWX_ALLOWED_JOB_TEMPLATES=      # empty means nothing can launch — the right default
```

**This is the best option if it is available to you.**

---

## 6. Open Dashboard links

The console renders these from a map in `apps/security-web/src/app/page.tsx`.
A tool with no entry shows *"Not available"* — which is why AWX showed nothing
before: it had no entry at all. It does now.

| Tool | URL | Login |
|---|---|---|
| Wazuh | https://localhost | `admin` / `SecretPassword` |
| Greenbone | https://localhost:9392 | `admin` / `admin` |
| AWX | http://localhost:8052 | set during install |

All three are overridable per environment:

```bash
NEXT_PUBLIC_WAZUH_DASHBOARD_URL=
NEXT_PUBLIC_GVM_DASHBOARD_URL=
NEXT_PUBLIC_AWX_DASHBOARD_URL=
```

### The one prompt that remains

SecurityIQ signs you in to the console, but your **browser** must still accept
each tool's self-signed certificate the first time you visit it. Until you do,
the tab shows a certificate warning rather than the console — the sign-in
succeeded, the browser simply refuses to load the page.

Visit each console once and accept the warning:

| | |
|---|---|
| Wazuh | https://localhost |
| Greenbone | https://localhost:9392 |
| Velociraptor | https://localhost:18889 |

After that, *Open Dashboard* goes straight in with no login form. A green dot on
the link means SecurityIQ can sign you in; without it, that tool presents its own
login (Velociraptor uses client certificates, NetBird its own identity provider,
and AWX and Fleet use bearer tokens a browser navigation cannot carry).

---

## 7. Verifying

```bash
npm run tools:status
```

Healthy looks like:

```
  ✓ Wazuh manager API       HTTP 401     https://localhost:55000/
  ✓ Wazuh indexer           HTTP 200     http://localhost:9200/_cluster/health
  ✓ Greenbone adapter       HTTP 200     http://localhost:18081/health
  ✓ Wazuh dashboard         HTTP 200     https://localhost/
  ✓ Greenbone GSA           HTTP 200     https://localhost:9392/
```

**HTTP 401 from the Wazuh API is correct** — it proves the API is listening and
demanding authentication. The connector authenticates separately.

Then reload the console: Integration health should show **healthy** for Wazuh
and GVM, and *Open Dashboard* should open each tool.

---

## 8. Stopping

```bash
npm run tools:down
```

Data volumes are kept, so the next start skips the Greenbone feed sync. To
reclaim the disk as well:

```bash
docker compose -f docker-compose.tools.yml --profile wazuh down -v
docker compose -f greenbone/compose.yaml down -v
```

# Wazuh · Greenbone/GVM · Ansible AWX

Deployment, configuration and cost comparison for the three engines SecurityIQ
integrates with.

**Pricing honesty:** only two figures below are publicly published. Everything
else is quoted per environment and requires contacting sales. Where a vendor
does not publish, this document says so rather than estimating.

---

## 0 · Target machine — what this laptop can actually run

Measured on the demo Mac, not estimated.

| | |
|---|---|
| **Chip** | Apple M2 (8 cores) |
| **Architecture** | **arm64** — matters for AWX, see §2.3 |
| **Physical RAM** | 24 GB |
| **Disk free** | 258 GB |
| **Docker Desktop allocation** | **8 CPU / 7.8 GB** ← *the real constraint* |
| Already consumed by SecurityIQ | ~565 MB (Postgres 35 MB · Neo4j 505 MB) |
| **Headroom inside Docker today** | **~7.2 GB** |

### Feasibility per engine on this machine

| Engine | Needs | Fits in 7.8 GB today? | Verdict |
|---|---|---|---|
| **Wazuh** single-node Docker | 4 CPU / 8 GB / 50 GB | ⚠️ **No** — needs the full 8 GB alone | Raise Docker to **12 GB** |
| **Greenbone** Community Docker | 2–4 CPU / 4–8 GB / 20–60 GB | ⚠️ **Tight** — 4 GB min fits, 8 GB does not | Raise Docker to **12 GB** |
| **AWX** via minikube | 4 CPU / 8–10 GB / 40 GB | ❌ **No** | Raise Docker to **14 GB** |
| **All three at once** | ~20 GB+ | ❌ **No** | Not viable on this laptop |
| SecurityIQ + contract mocks | ~1 GB | ✅ **Yes, running now** | No change needed |

> **The single change that unblocks everything:**
> **Docker Desktop → Settings → Resources → Memory**, raise from **7.8 GB**.
> With 24 GB physical, allocating **12–14 GB** leaves 10–12 GB for macOS.
>
> Run **one** engine at a time. Three at once will not fit, and there is no
> reason to — each is verified independently.

### Disk

258 GB free is ample. Rough footprints: Wazuh ~10 GB (indexer grows with
retention), Greenbone ~20 GB after feed sync, AWX ~15 GB of images.

---

## 1 · At a glance

| | **Wazuh** | **Greenbone / GVM** | **Ansible AWX** |
|---|---|---|---|
| **Role in SecurityIQ** | Endpoint telemetry, FIM, SCA, inventory | Authenticated vulnerability scanning | Remediation execution |
| **Feeds** | D1, D2, D5 | D5 | Response / D5 validation |
| **Open-source edition** | ✅ Full, free | ✅ Community Edition, free | ✅ Free |
| **Local install effort** | 🟢 Low — Docker Compose | 🟡 Medium — Docker Compose + long feed sync | 🔴 High — **needs Kubernetes** |
| **Runs on a Mac?** | ✅ via Docker | ✅ via Docker | ⚠️ only via minikube/kind |
| **Cloud option** | ✅ **Wazuh Cloud** | ✅ Greenbone Cloud (⚠️ gateway needed) | ✅ Red Hat AAP on Azure / AWS |
| **Free trial** | **14 days**, no card | Free Community Edition | **60 days** |
| **Endpoints SecurityIQ uses** | 8 | 5 | 4 |
| **Recommended for demo** | Real or mock | **Mock** | **Mock** |

---

## 2 · Local installation

### 2.1 Wazuh — easiest of the three

Set the kernel limit first. The indexer creates many virtual memory areas and
will not start under the Linux default:

```bash
sysctl -w vm.max_map_count=262144
```

```bash
git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.7 && cd wazuh-docker/single-node/
```

```bash
docker compose -f generate-indexer-certs.yml run --rm generator
```

```bash
docker compose up -d
```

Dashboard at `https://<host>` — `admin` / `SecretPassword`. **Change it.**

| Port | Service |
|---|---|
| 443 | Dashboard |
| **55000** | **Manager API — what SecurityIQ calls** |
| **9200** | **Indexer — required for alerts** |
| 1514 / 1515 | Agent data / enrolment |

**Alternative — the installation assistant** (Linux host only, not macOS):

```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a
```

Sizing for 1–25 agents: **4 vCPU, 8 GiB, 50 GB**. For 50–100 agents: 8 vCPU, 8 GiB, 200 GB.

#### macOS agent

```bash
curl -O https://packages.wazuh.com/4.x/macos/wazuh-agent-4.14.7-1.arm64.pkg
```

```bash
echo "WAZUH_MANAGER='<ip>' && WAZUH_REGISTRATION_PASSWORD='<pw>' && WAZUH_AGENT_GROUP='macos'" > /tmp/wazuh_envs && sudo installer -pkg wazuh-agent-4.14.7-1.arm64.pkg -target /
```

```bash
sudo launchctl bootstrap system /Library/LaunchDaemons/com.wazuh.agent.plist
```

---

### 2.2 Greenbone Community Edition

```bash
export DOWNLOAD_DIR=$HOME/greenbone-community-edition && mkdir -p $DOWNLOAD_DIR
```

```bash
curl -f -O -L https://greenbone.github.io/docs/latest/_static/compose.yaml --output-dir "$DOWNLOAD_DIR"
```

```bash
docker compose -f $DOWNLOAD_DIR/compose.yaml pull && docker compose -f $DOWNLOAD_DIR/compose.yaml up -d
```

```bash
docker compose -f $DOWNLOAD_DIR/compose.yaml exec -u gvmd gvmd gvmd --user=admin --new-password='<password>'
```

Web UI at **https://127.0.0.1**. Requires **2–4 CPU, 4–8 GB RAM, 20–60 GB disk**.

> **Two caveats.** Greenbone's own docs state this setup is *"not intended for
> production."* And the initial NVT feed sync is long — the docs decline to
> commit to a duration. **Never start this the morning of a demo.**

---

### 2.3 Ansible AWX — the awkward one

Since **v18.0 the AWX Operator on Kubernetes is the only supported path.**
Docker Compose exists in the repo but is *"only recommended for
development/test-oriented deployments, and has no official published release."*

**It IS possible locally.** There are two paths, and on Apple Silicon only one
of them is a real option.

#### Path A — minikube + awx-operator (the supported route)

```bash
brew install minikube
```

```bash
minikube start --cpus=4 --memory=8g --disk-size=40g --driver=docker
```

```bash
git clone https://github.com/ansible/awx-operator.git && cd awx-operator && git checkout tags/2.7.2
```

`kustomization.yaml`:

```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - github.com/ansible/awx-operator/config/default?ref=2.7.2
  - awx-demo.yml
images:
  - name: quay.io/ansible/awx-operator
    newTag: 2.7.2
namespace: awx
```

`awx-demo.yml`:

```yaml
apiVersion: awx.ansible.com/v1beta1
kind: AWX
metadata:
  name: awx-demo
spec:
  service_type: nodeport
```

```bash
kubectl apply -k . && kubectl config set-context --current --namespace=awx
```

```bash
kubectl get secret awx-demo-admin-password -o jsonpath="{.data.password}" | base64 --decode ; echo
```

Expect **15–30 minutes** for first image pulls, plus several more for the
operator to reconcile.

#### Path B — docker-compose development environment

```bash
git clone -b 24.6.1 https://github.com/ansible/awx.git && cd awx && make docker-compose-build && make docker-compose
```

> ⚠️ **Ansible tests this on "macOS 11 on x86_64 systems only."** On Apple
> Silicon (arm64) it may build under emulation or fail outright. Ansible also
> states it is unstable and to *"proceed at your own risk."*
> **On an M-series Mac, Path A is the only path worth attempting.**

#### Resource requirements

**Neither Ansible document publishes CPU or memory minimums** — this was
checked. The figures below are derived from the components AWX actually runs
(web, task, postgres, redis, receptor, execution environment, plus the
Kubernetes control plane), not quoted from a spec sheet.

| | Minimum | Comfortable |
|---|---|---|
| minikube VM | 4 CPU / 8 GB | **4 CPU / 10 GB** |
| Disk | 20 GB | 40 GB |
| **Docker Desktop total** | 10 GB | **14 GB** (minikube + existing containers) |

> **Recommendation: possible, but weigh it.** SecurityIQ calls exactly **four**
> AWX endpoints — `ping`, `hosts`, `job_templates/{id}/launch`, `jobs/{id}`.
> Running a Kubernetes cluster and ~8 GB of containers to serve four HTTP calls
> is a poor trade when the contract mock already covers all four, including the
> job-failure path.

---

## 3 · Cloud options

| | **Wazuh Cloud** | **Greenbone Cloud** | **Red Hat AAP** |
|---|---|---|---|
| Hosting | AWS | **Germany** (GDPR / digital sovereignty) | Azure & AWS Marketplace |
| Managed by vendor | ✅ | ✅ | ✅ managed *or* self-managed |
| Trial | **14 days, no card** | — | **60 days** |
| Billing unit | Agents + retention + data capacity | **IP addresses** | **100-node packs** |
| Reaches internal hosts? | ✅ agents dial **out** | ⚠️ **needs a gateway component** | ✅ |
| Setup effort | 🟢 Low | 🟡 Medium | 🟡 Medium |

**The asymmetry that matters:** Wazuh agents connect *outbound*, so no firewall
changes. Greenbone's scanner sits *outside* your network and must probe inward —
so scanning `10.x.x.x` requires deploying their gateway. For internal endpoint
scanning, **local Greenbone is genuinely simpler than cloud.**

---

## 4 · Pricing

### Published figures

| Product | Price | Source |
|---|---|---|
| Wazuh (all open-source editions) | **Free** | Open source |
| Greenbone Community Edition | **Free** (Community Feed) | Open source |
| **Greenbone OPENVAS BASIC** | **€2,524 / year** | Published |
| AWX | **Free** | Open source |

### Quoted per environment — not published

| Product | Model | What is known |
|---|---|---|
| **Wazuh Cloud** | Agents + indexed retention + data capacity | Configurable at signup; adjustable up or down. No public per-agent rate. |
| **Greenbone appliances** | Per environment scanned | Vendor states the range spans *"a few euros per month to several hundred thousand euros"* depending on virtual vs physical appliance. |
| **Greenbone Cloud** | **Per IP address** | Credit card self-service. **≥250 IPs** can be purchased on account via sales. |
| **Red Hat AAP** | **Packs of 100 managed nodes** | A node = any automated server, VM, network device or cloud instance. No tiers or usage add-ons — cost is purely the number of 100-node packs. List price not public. |

> **Do not put an estimate in a budget from this document.** Three of the four
> commercial products publish no list price. Get written quotes.

### Cost shape for a 1,000-endpoint estate

| Approach | Licence cost | Real cost |
|---|---|---|
| **All open-source** (Wazuh + GVM CE + AWX) | **€0** | Infrastructure + engineering + **the SOC staffing the strategy identifies as unavoidable** |
| Wazuh Cloud + GVM CE + AWX | Wazuh Cloud only | Less infrastructure to operate |
| Fully commercial | Greenbone appliance + AAP (10 × 100-node packs) + Wazuh Cloud | Vendor support and SLAs |

The PTG strategy's own finding holds: the licence saving is real, but **24×7
threat hunting has no open-source substitute** — it is a staffing commitment,
not a tooling gap.

---

## 5 · SecurityIQ configuration

Identical for local or cloud — only the URLs change.

```bash
# Wazuh
WAZUH_API_URL=https://wazuh-manager:55000
WAZUH_API_USER=securityiq-readonly
WAZUH_API_PASSWORD=${WAZUH_API_PASSWORD}
WAZUH_INDEXER_URL=https://wazuh-indexer:9200   # alerts only

# Greenbone
GVM_API_URL=https://gvm:9390
GVM_USERNAME=securityiq-scan
GVM_PASSWORD=${GVM_PASSWORD}
GVM_DEFAULT_CREDENTIAL_REF=<uuid-held-inside-gvm>

# AWX
AWX_API_URL=https://awx
AWX_TOKEN=${AWX_TOKEN}
AWX_ALLOWED_JOB_TEMPLATES=42,43
```

### Least privilege

| Engine | Grant | Never grant |
|---|---|---|
| Wazuh | `agent:read`, `syscollector:read`, `syscheck:read`, `sca:read`, `vulnerability:read` | `active-response:command` — SecurityIQ enforces through AWX, gated |
| GVM | Read reports; create targets/tasks | Credential read. `GVM_DEFAULT_CREDENTIAL_REF` names a credential GVM holds — SecurityIQ never receives it |
| AWX | Read inventory/jobs; **execute allow-listed templates only** | Org admin, credential read, template edit |

**The AWX allow-list defaults to empty, and empty means nothing launches.**
Every job is additionally scoped with `limit` to a single host.

---

## 6 · Verification

```bash
curl -s "$API/api/v1/integrations/health" -H "Authorization: Bearer $TOKEN"
```

```bash
curl -s -X POST "$API/api/v1/integrations/wazuh/sync" -H "Authorization: Bearer $TOKEN"
```

```bash
./scripts/e2e-scenario.sh --fresh
```

The scenario prints which URLs it used, so a run's verification status is never
ambiguous:

| Status | Meaning |
|---|---|
| **PASSING CODE TEST** | Unit test. Proves SecurityIQ's own logic. |
| **CONTRACT-MOCK VERIFIED** | Ran against `tools/mock-externals`. Proves adapters and orchestration. |
| **REAL INTEGRATION VERIFIED** | Ran against a real deployment. |

---

## 7 · Recommendation

**For a demo:** all three on contract mocks. Full story, seconds to run, nothing
to provision, and it fits comfortably in the current 7.8 GB Docker allocation.
State plainly that external data is mocked — it reads as rigour.

**First real integration: Wazuh Cloud.** 14-day trial, no card, agents dial
outbound so no firewall work, and — decisively for this laptop — **it consumes
no local resources at all**. It produces genuine hostnames, package inventory
and CVEs, and is the highest-value source: a second independent source is what
lifts endpoints past the automation-confidence gate.

**Second: Greenbone Community Edition locally**, started a day ahead, pointed at
2–3 Linux hosts with SSH already enabled. Authenticated scanning is where it
earns its keep — not on a firewalled Mac laptop.

**Last: AWX.** Only when there is a real Kubernetes cluster or a Red Hat AAP
subscription. Four endpoints do not justify standing up Kubernetes.

---

## Sources

- [Wazuh Docker deployment](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html) · [Quickstart](https://documentation.wazuh.com/current/quickstart.html) · [macOS agent](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-macos.html) · [Cloud](https://wazuh.com/cloud/)
- [Greenbone Community Docs](https://greenbone.github.io/docs/latest/) · [Products](https://www.greenbone.net/en/products/) · [OPENVAS BASIC](https://www.greenbone.net/en/openvas-basic/) · [Cloud Service](https://www.greenbone.net/en/cloud-service/)
- [AWX Operator](https://github.com/ansible/awx-operator) · [AAP pricing](https://www.redhat.com/en/technologies/management/ansible/pricing) · [AAP on Azure](https://www.redhat.com/en/technologies/management/ansible/azure) · [AAP trial](https://www.redhat.com/en/technologies/management/ansible/trial)

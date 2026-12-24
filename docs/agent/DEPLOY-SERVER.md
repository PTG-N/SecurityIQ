# Deploying the agent control plane for the pilot

For the infra / DevOps team. This covers the **agent-control** part of
`services/security-api` (the server the SecurityIQ endpoint agent talks to)
for a pilot of 10–20 internal Windows and Linux devices. Agent packages and
installers are in `packaging/README.md`; per-OS device tests are in
`docs/agent/TESTING.md`.

Placeholders used below:

| Placeholder | Example | Meaning |
| --- | --- | --- |
| `agents.securityiq.corp.example` | | Hostname the agents use (mTLS) |
| `securityiq.corp.example` | | Hostname of the console, its `/auth/*` sign-in routes and the admin API (identity-provider sign-in with MFA, no client certificate) |
| `$TENANT` | `default` | SecurityIQ tenant slug the identity-provider users belong to (`AUTH_TENANT`) |
| `$TOKEN` | | A SecurityIQ API token (`siqat1.…`, Bearer), created by an administrator in Identity → API tokens (`docs/agent/IDENTITY.md` 6) |
| `$API` | `https://securityiq.corp.example/api/v1/agent-control/admin` | Admin API base |

Keep one API instance for the pilot (see "Limits of the pilot set-up").

---

## 0. Checklist

- [ ] 1. Azure resources: Key Vault (Premium) or Managed HSM + Key Vault, Blob storage, Postgres,
      and the event pipeline (ClickHouse, NATS, ingest service; section 1d)
- [ ] 2. Keys and the device CA certificate created per tenant
- [ ] 3. Environment variables set (section 3); `.env.example` has every one
- [ ] 4. Migrations run, in order
- [ ] 5. Reverse proxy with mTLS in front of the API; agent hostname and its TLS certificate
- [ ] 6. API started; **readiness** shows `"ready": true`
- [ ] 7. Identity provider: Entra app registration, app roles, Conditional Access MFA (`docs/agent/IDENTITY.md` section 9); a test sign-in with and without MFA
- [ ] 7. Fleet enrolment token created
- [ ] 8. First signed policy published (tenant default and/or per device group)
- [ ] 9. Rule bundle and hash set published (optional for the first devices)
- [ ] 10. Devices installed (`packaging/README.md`), enrolled, events arriving
- [ ] 11. ISOLATE and release rehearsed on one test VM (section 11)
- [ ] 12. Backups and monitoring in place
- [ ] 13. Phase 2 only: access broker in its own internet-facing zone, connectors beside the apps (section 14)

---

## 1. Azure resources

### 1a. Key Vault: command key and device CA

Two keys per tenant, both **non-exportable EC-HSM, curve P-256**, used with
**ES256** (Key Vault signs a SHA-256 digest; the API sends the digest, the
key never leaves the HSM):

| Key name (default template) | Signs | Env var for the template |
| --- | --- | --- |
| `siq-command-key-<tenant id>` | every command, policy and pushed artefact | `AGENT_AZURE_KV_COMMAND_KEY` |
| `siq-device-ca-<tenant id>` | the agents' client certificates | `AGENT_AZURE_KV_DEVICE_CA_KEY` |

Plus one **secret** per tenant, `siq-device-ca-cert-<tenant id>`
(`AGENT_AZURE_KV_DEVICE_CA_CERT_SECRET`): the device CA certificate PEM.

Choose one:

- **Key Vault, Premium SKU** (recommended for the pilot): EC-HSM keys and the
  secret live in the same vault. Set only `AGENT_AZURE_KEYVAULT_URL`.
- **Managed HSM**: holds keys only, **no secrets**. Put the CA certificate
  secret in a separate Key Vault (Standard is enough; it is public data) and
  set `AGENT_AZURE_KV_SECRET_URL` to it. The readiness check fails without it.

Vault settings: **soft delete and purge protection on** (losing the command
key means every agent must be reinstalled). Network: private endpoint or
firewall allowing only the API's subnet.

Create the keys (Premium vault shown; for a Managed HSM use `--hsm-name`):

```bash
TENANT=<tenant id>
az keyvault key create --vault-name <vault> --name siq-command-key-$TENANT \
  --kty EC-HSM --curve P-256 --ops sign verify
az keyvault key create --vault-name <vault> --name siq-device-ca-$TENANT \
  --kty EC-HSM --curve P-256 --ops sign verify
```

Make and store the device CA certificate with the tool in this repository (it
signs the certificate inside the vault; run it as an operator who is
signed in with `az login` and may get/sign the key and set the secret):

```bash
# from the repository root, Node 22+, no npm install needed
node --experimental-strip-types --no-warnings \
  --import ./services/security-api/src/modules/agent-control/__selfcheck__/register.mjs \
  services/security-api/src/modules/agent-control/tools/make-device-ca.ts \
  --vault https://<vault>.vault.azure.net --tenant $TENANT --az --store --out device-ca-$TENANT.pem
# Managed HSM: --vault https://<hsm>.managedhsm.azure.net --secret-vault https://<kv>.vault.azure.net
```

Keep `device-ca-$TENANT.pem`: the reverse proxy needs it (section 5).

**Permissions of the API's identity** (managed identity recommended):

| On | Needs | Why |
| --- | --- | --- |
| command key, device CA key | `keys/get` (read) | public key, key type check (must be EC-HSM) |
| command key, device CA key | `keys/sign` | signing commands, policy, artefacts, certificates |
| the vault (key creation) | `keys/create` | **command-key rotation** creates a NEW key `siq-command-key-<tenant>-r<suffix>` |
| the secret vault | `secrets/get` | device CA certificate |

With Azure RBAC on a Key Vault: a custom role with data actions
`Microsoft.KeyVault/vaults/keys/read`, `…/keys/sign/action`,
`…/keys/create/action` and `Microsoft.KeyVault/vaults/secrets/getSecret/action`
is the least privilege; the built-in *Key Vault Crypto User* + *Key Vault
Secrets User* cover everything except rotation. With access policies: keys
Get, Sign, Create; secrets Get. Managed HSM: the equivalent local RBAC role
on the two key names (or the `/keys` scope, for rotation). The API never
needs decrypt, wrap/unwrap (unless the deprecated `azure-keyvault-wrapped`
provider is used), delete or purge, and never writes secrets.

### 1b. Blob storage (release artefacts, software packages, agent uploads)

- One StorageV2 account, HTTPS only, public blob access off, shared-key
  access **off** (the API refuses shared keys in production).
- Two private containers: `agent-artifacts` (release artefacts and software
  packages, read by every device of the tenant) and `agent-artefact-uploads`
  (forensic bundles uploaded by agents, per tenant).
- Role for the API's identity: **Storage Blob Data Contributor** on both
  containers.
- Recommended: blob soft delete (14 days), versioning on `agent-artifacts`.
  The API deletes uploads itself after `AGENT_ARTEFACT_RETENTION_DAYS`; no
  lifecycle rule is needed.

A single-VM pilot may use local disk instead (`AGENT_STORAGE_BACKEND=filesystem`,
`AGENT_ARTIFACT_DIR`, `AGENT_ARTEFACT_UPLOAD_DIR`; encrypted disk, readable by
the API user only, included in the VM backup). The readiness check warns.

### 1c. Postgres

Azure Database for PostgreSQL Flexible Server, version 16, TLS required,
private access. Two roles, as in `.env.example`:

- **owner** (`DATABASE_OWNER_URL`): runs migrations only. It creates the
  application role `securityiq_app` and forces row-level security.
- **application** (`DATABASE_URL`, user `securityiq_app`): what the API uses.
  Set its password after the first migration
  (`ALTER ROLE securityiq_app PASSWORD '…'`) and store both URLs in Key Vault
  or the hosting platform's secret store, not in a file.

### 1d. Event pipeline: ClickHouse, NATS JetStream, ingest service

Decision 17 moves the high-volume agent telemetry off PostgreSQL
(docs/agent/EVENT-PIPELINE.md). The API keeps terminating the agent
session; it publishes each validated batch to the **ingest service**, which
stores it in **NATS JetStream** and writes it to **ClickHouse**. Without
these, run the API with `AGENT_EVENT_STORE=postgres` (everything in
PostgreSQL, fine for a few dozen devices, not for the People Tech rollout
beyond about 50 laptops).

**The hosting choice is open** (SME section 13, "decision open"). The options:

| Component | Option | Notes |
| --- | --- | --- |
| ClickHouse | **Self-hosted on Azure VMs** (e.g. `D8s_v5`/`E8s_v5`, Premium SSD v2), ClickHouse Keeper on 3 small VMs for replication | Cheapest at 10–25k devices; we run upgrades, backups and Keeper. Two availability zones per shard. |
| | **AKS with the Altinity ClickHouse operator** (Apache-2.0) | Fits if the platform is already AKS; operator handles replicas, Keeper and rolling upgrades. Needs persistent volumes on Premium SSD v2 and careful node sizing. |
| | **Managed ClickHouse** (ClickHouse Cloud on Azure, from the Azure Marketplace) | Least operations; data leaves our subscription to the vendor's Azure tenancy (private link available); cost scales with storage and compute. Needs a DPDP/data-residency review (Azure India regions availability to confirm). |
| NATS JetStream | **3 VMs or 3 AKS pods** (official Helm chart), file storage on Premium SSD, replicas 3 | Small footprint (2–4 vCPU, 4–8 GB each). There is no Azure-managed NATS; Synadia Cloud is the vendor-managed option. |
| Ingest service | Same platform as the API (Container Apps, AKS or VM scale set), 2+ replicas | Stateless; one writer replica per partition of the stream (section 7 of EVENT-PIPELINE.md). |

Sizing for 1,500, 10,000 and 25,000 devices is in EVENT-PIPELINE.md
section 7 and its "As built" measurements.

Security, whatever the hosting:

- Private network only (private endpoints / internal load balancers); only
  the API reaches the ingest service, only the ingest service reaches NATS,
  the API and the ingest service reach ClickHouse.
- ClickHouse users (create them with an administrator account, then disable
  `default`):

  ```sql
  CREATE USER siq_writer IDENTIFIED WITH sha256_password BY '…';
  GRANT CREATE DATABASE, CREATE TABLE, ALTER TABLE, INSERT, SELECT ON siq.* TO siq_writer;
  GRANT SELECT ON system.parts TO siq_writer;
  CREATE USER siq_reader IDENTIFIED WITH sha256_password BY '…' SETTINGS readonly = 2, max_execution_time = 30;
  GRANT SELECT ON siq.events, siq.event_loss TO siq_reader;
  CREATE ROW POLICY siq_tenant_events ON siq.events
    USING tenant_id = toUUIDOrZero(getSetting('SQL_siq_tenant')) TO siq_reader;
  CREATE ROW POLICY siq_tenant_loss ON siq.event_loss
    USING tenant_id = toUUIDOrZero(getSetting('SQL_siq_tenant')) TO siq_reader;
  ```

  and `<custom_settings_prefixes>SQL_</custom_settings_prefixes>` in the
  server configuration. The row policy is the database-level guard behind the
  API's own tenant predicate (EVENT-PIPELINE.md section 5). On ClickHouse
  Cloud use the same statements from the SQL console.
- TLS: ClickHouse HTTPS (8443) and NATS TLS. The API refuses plain `http://`
  pipeline URLs in production unless `EVENT_PIPELINE_PRIVATE_HTTP=true` is set
  for a private network you have reviewed.
- Secrets (ingest token, NATS token, ClickHouse passwords) in Key Vault,
  mounted as files (`*_FILE` variables); both services refuse to start
  without them.
- Back-ups: `BACKUP TABLE siq.events TO AzureBlobStorage(...)` daily (or the
  managed service's back-ups), test restore quarterly. NATS holds at most 7
  days of not-yet-stored events and needs no back-up.
- Archive (12 months, SME section 10): not built; EVENT-PIPELINE.md section 4.

---

## 2. Before the first start: the tenant

Users sign in to the console through the identity provider (Microsoft
Entra ID for People Tech; any OIDC provider works) with MFA:
`docs/agent/IDENTITY.md`, section 9 has the step-by-step Entra app
registration (redirect URI `https://securityiq.corp.example/auth/callback`,
app roles, group claims, the Conditional Access MFA policy). Sessions are
server-side cookies; automation uses scoped, expiring API tokens. The
`tenant` row named by `AUTH_TENANT` (default `default`) must exist
(platform set-up, outside agent-control).

Entra app roles (values) map onto SecurityIQ roles (`AUTH_ROLE_MAP`,
IDENTITY.md 5.3); the capability each task checks:

| Task | Role(s) (app role value) | Capability checked |
| --- | --- | --- |
| Tokens, devices, revoke, artefacts, readiness | `ADMINISTRATOR` (`SecurityIQ.Administrator`), `IT_OPERATIONS` (`SecurityIQ.ITOperator`), `ENDPOINT_SECURITY` or `PLATFORM_ADMIN` | `endpoint:agent_manage` |
| Publish policy | `ADMINISTRATOR`, `ENDPOINT_SECURITY` | `agent_policy:publish` |
| Command-key rotation | `PLATFORM_ADMIN` | `config:write` **and** `endpoint:agent_manage` |
| Propose a response action | `ANALYST` (`SecurityIQ.Analyst`), `SOC_ANALYST`, `ENDPOINT_SECURITY` | `response:recommend` |
| Approve it (never your own) | `RESPONSE_APPROVER` (`SecurityIQ.ResponseApprover`, the SME's "second analyst"), `CISO`, `BUSINESS_OWNER` | `response:approve` |
| Execute it, release it | `ANALYST`, `ENDPOINT_SECURITY`, `IT_OPERATIONS` | `response:execute` |
| Read and verify the audit log | `ADMINISTRATOR`, `COMPLIANCE_AUDIT` (`SecurityIQ.Auditor`) | `audit:read` |
| Activate a detection rule (never your own) | `DETECTION_ENGINEER` (`SecurityIQ.DetectionEngineer`) | `rule:approve` |
| Read-only console | `VIEWER` (`SecurityIQ.Viewer`) | `endpoint:read`, `report:read`, … |
| API tokens, sessions | `ADMINISTRATOR`, `PLATFORM_ADMIN` | `api_token:manage`, `user:write` |

---

## 3. Environment variables

Every variable agent-control reads is in `.env.example` with a comment. For
the pilot:

**Must set**

| Variable | Pilot value |
| --- | --- |
| `NODE_ENV` | `production` |
| `AUTH_MODE` | `oidc` (the default; `entra` is accepted). `dev` stops the API in production |
| `OIDC_ISSUER` | `https://login.microsoftonline.com/<directory id>/v2.0` |
| `OIDC_CLIENT_ID` | the app registration's application (client) id |
| `OIDC_CLIENT_SECRET_FILE` | path of the client secret mounted from Key Vault (never in an env file) |
| `OIDC_REDIRECT_URI` | `https://securityiq.corp.example/auth/callback`, exactly as registered |
| `OIDC_EXPECTED_TID` | the directory (tenant) id: tokens from other directories are refused |
| `AUTH_MFA_MODE` / `AUTH_MFA_VALUES` | `acrs` / `c1` with the Entra authentication context (IDENTITY.md 9.5), or `amr` / `mfa` |
| `WEB_ORIGIN` / `AUTH_CONSOLE_URL` | `https://securityiq.corp.example` (CSRF origin check, where the browser lands after sign-in) |

Optional: `AUTH_ROLE_MAP` (JSON, IdP claim value → role), `AUTH_SESSION_IDLE_MINUTES`
(30), `AUTH_SESSION_ABSOLUTE_HOURS` (12), `ACCESS_TICKET_MINUTES` (240),
`API_TOKEN_MAX_DAYS` (30); the full list is IDENTITY.md section 10. A missing or
invalid OIDC configuration means **nobody can sign in** (readiness reports
`identity`); there is never a fallback to development users.
| `DATABASE_URL` / `DATABASE_OWNER_URL` | see 1c (owner only where migrations run) |
| `AGENT_ENROLMENT_SECRET` | a long random value (legacy v1 ingest; the API will not start in production without one; agent-control does not use it) |
| `AGENT_COMMAND_KEY_PROVIDER` | `azure-keyvault` |
| `AGENT_DEVICE_CA_PROVIDER` | `azure-keyvault` |
| `AGENT_AZURE_KEYVAULT_URL` | `https://<vault>.vault.azure.net` or `https://<hsm>.managedhsm.azure.net` |
| `AGENT_AZURE_KV_SECRET_URL` | only with a Managed HSM: the Key Vault holding the CA certificate secret |
| `AGENT_TRUSTED_PROXY_ADDRESSES` | the reverse proxy's source IP address(es), exact, comma-separated (section 5) |
| `AGENT_APPROVAL_MAX_AGE_MINUTES` | e.g. `30`: how long a passed gate evaluation may be used to issue its command |
| `AGENT_STORAGE_BACKEND` | `azure-blob` (or `filesystem`, see 1b) |
| `AGENT_AZURE_BLOB_ACCOUNT_URL` | `https://<account>.blob.core.windows.net` (azure-blob) |
| `AGENT_ARTIFACT_DIR`, `AGENT_ARTEFACT_UPLOAD_DIR` | filesystem backend only |

**Event pipeline** (section 1d; omit all of these for `AGENT_EVENT_STORE=postgres`)

| Variable | Value |
| --- | --- |
| `AGENT_EVENT_STORE` | `pipeline` |
| `INGEST_URL` | `https://ingest.<private zone>:8080` (the ingest service) |
| `INGEST_TOKEN_FILE` | file with the bearer token shared with the ingest service |
| `CLICKHOUSE_URL` | `https://<clickhouse host>:8443` |
| `CLICKHOUSE_USER` / `CLICKHOUSE_PASSWORD_FILE` | `siq_reader` and its password file |
| `CLICKHOUSE_DATABASE` | `siq` (default) |
| `CLICKHOUSE_QUERY_TIMEOUT_SECONDS` | `30` (default; at most 120) |

The ingest service: `INGEST_LISTEN`, `INGEST_TOKEN_FILE`, `NATS_URL`,
`NATS_TOKEN_FILE`, `CLICKHOUSE_URL`, `CLICKHOUSE_USER=siq_writer`,
`CLICKHOUSE_PASSWORD_FILE`, `STREAM_MAX_BYTES` (from the disk you gave NATS),
`STREAM_MAX_AGE=168h`, `STREAM_REPLICAS=3`, `WRITER_SINGLE` (`true` with one
writer replica; enables expired-message counting).

**Identity:** use the platform's managed identity. Set `AZURE_CLIENT_ID` only
for a user-assigned identity. `IDENTITY_ENDPOINT` / `IDENTITY_HEADER` are set
by App Service / Container Apps; never set them by hand. Avoid
`AZURE_CLIENT_SECRET` (readiness warns).

**Leave unset / default** (dev or tuning only): `AGENT_REQUIRE_CLIENT_CERT`
(defaults to required in production and cannot be turned off there),
`AGENT_COMMAND_KEY_FILE`, `AGENT_DEVICE_CA_KEY_FILE`, `AGENT_DEVICE_CA_CERT_FILE`,
`AGENT_COMMAND_KEY_ROTATION_DIR`, `AGENT_AZURE_KV_REQUIRE_HSM`,
`AGENT_AZURE_BLOB_AUTH`, `AGENT_AZURE_BLOB_ACCOUNT_KEY`, the `AGENT_RATE_*`
limits, `AGENT_SESSION_*`, `AGENT_COMMAND_LIFETIME_SECONDS`,
`AGENT_CERT_LIFETIME_DAYS` (30), `AGENT_ENROLMENT_TOKEN_MAX_TTL_HOURS`.
`AGENT_SOFTWARE_PUBLISH_TENANTS` stays empty unless software installs are in
the pilot.

**Legacy v1 posture endpoint (SR-01):** `INGEST_V1_AGENT_REPORT_ENABLED`
defaults to `false`. Then `POST /api/v1/agent/report` answers **410 Gone**
with a pointer to `POST /api/v1/agent-control/posture`, and its body is not
read. Leave it `false` for the pilot: that endpoint is unauthenticated and
writes into the tenant named `default`. Set `true` only while agents of the
old generation still report there, and only in a deployment whose `default`
tenant holds none of the pilot devices.

### Request body limits (SR-15)

`main.ts` installs one parser with a **256 KiB** limit for JSON and
urlencoded bodies (`services/security-api/src/body-limits.ts`), and turns
Nest's own parser off. Larger limits apply only on these routes:

| Route | JSON limit | Why |
| --- | --- | --- |
| `POST /api/v1/agent-control/admin/policies` | 1 MiB | signed policy is capped at 256 KiB of section text; sections sent as JSON strings are escaped |
| `POST /api/v1/agent/report` | 5 MiB, **only while** `INGEST_V1_AGENT_REPORT_ENABLED=true` | the old agents' posture batch (same cap as `agent-control/posture`) |
| `POST /api/v1/endpoint-security/malware/scans` | 8 MiB | up to 8 uploaded files of 4 MiB, base64, scanned on the server by `siq-filescan` (decision 15) |

Smaller or different on purpose:

- `POST /api/v1/agent-control/enrol`: 64 KiB, raw bytes kept for the body
  signature (unauthenticated).
- Every other `/api/v1/agent-control/*` route except `admin/*` is not parsed
  before authentication: `AgentRequestGuard` reads the body with the route's
  own cap (session, events and posture 5 MiB; renew and upload-complete
  64 KiB; upload chunks 4 MiB raw) after checking the device, its key and
  certificate and the request signature. `POST /api/v1/agent/telemetry`
  (decision 15, the same pipeline as `agent-control/events`) is read the
  same way.
- Uploads (`admin/software-packages/*`, `admin/artifacts/*`) are streamed as
  `application/octet-stream`; the JSON and form parsers never read them.

A body over its limit gets `413` (`application/problem+json`, connection
closed); invalid JSON gets `400` with a fixed title. Set the reverse proxy's
own body limit at or above the largest of these (agent uploads: 4 MiB per
chunk; software packages: `AGENT_SOFTWARE_PACKAGE_MAX_BYTES`).

---

## 4. Migrations

Run as the **owner** role, from `services/security-api`, before the first
start and after every update:

```bash
cd services/security-api
DATABASE_OWNER_URL='postgres://<owner>:<pw>@<host>:5432/securityiq?sslmode=require' npm run migration:run
```

TypeORM applies every pending migration in timestamp order. The
agent-control ones, which must all be present, are:

```
1735870000000-AgentControl              1735930000000-AgentApprovalUse
1735880000000-AgentFleetEnrolmentTokens 1735940000000-AgentSoftwarePackage
1735890000000-AgentCommandAccepted      1735950000000-AgentArtifactRelease
1735900000000-ResponseAgentOperations   1735960000000-AgentCommandKeyRotation
1735910000000-AgentArtefactUpload       1735970000000-AgentKeyResign
1735920000000-AgentTenantSettings       1735980000000-AgentDeviceGroupPolicy
                                        1735990000000-AgentAutoQuarantine
                                        1736000000000-AgentHeartbeatIsolation
```

All are additive. Never run `migration:revert` on the pilot database. The
readiness check reports any that is missing.

---

## 5. mTLS front end, agent hostname and TLS certificate

The API listens on **plain HTTP** (`PORT`, default 8000). TLS, including the
agents' client certificates, terminates at a reverse proxy. The API never
sees the certificate itself; it trusts exactly one header, and only from the
proxy's address.

**What the API expects (`agent-request.guard.ts`, `wire/request-auth.ts`):**

- `X-Client-Cert-Sha256`: SHA-256 fingerprint of the verified client
  certificate's DER, hex (upper or lower case, colons allowed).
- It is accepted **only** when the TCP peer address of the request is listed
  in `AGENT_TRUSTED_PROXY_ADDRESSES` (exact match, IPv4-mapped IPv6 is
  normalised). The same header from any other address is refused (401).
- In production every agent call except `POST /api/v1/agent-control/enrol`
  needs it (enrolment happens before the device has a certificate). The API
  then checks the fingerprint against its own certificate table (issued, not
  revoked, not expired, this device's), so the proxy needs **no CRL**:
  revocation is enforced by the API.
- `X-Forwarded-For`: the client address, used for the pre-authentication and
  enrolment rate limits (the right-most entry that is not a trusted proxy).

**What the proxy must do:**

1. Serve `agents.securityiq.corp.example` on 443, TLS 1.2+ (1.3 preferred).
2. Request a client certificate **optionally** (enrolment comes without one)
   and verify it against the **device CA certificate(s)**
   (`device-ca-<tenant>.pem` from step 1a; concatenate one per tenant).
   Device certificates carry **Ed25519** keys signed by a P-256 CA: the
   proxy's TLS library must accept Ed25519 client certificates (OpenSSL
   1.1.1 or later does; checked with OpenSSL 3.0 for this guide).
3. **Remove any `X-Client-Cert-Sha256` the client sent**, and set it only
   when a certificate was presented and verified.
4. Set `X-Forwarded-For` (replace, do not append to a client-supplied value).
5. Forward only `/api/v1/agent-control/` **excluding** `/api/v1/agent-control/admin/`
   on the agent hostname. The admin API and console stay on
   `securityiq.corp.example`, without client certificates.
6. Timeouts and sizes: read timeout ≥ 60 s (the session long poll holds 25 s);
   request bodies up to 6 MiB on the agent hostname (event batches ≤ 5 MiB,
   upload chunks 4 MiB); on the admin hostname allow the largest software
   package or artefact you publish (default cap 2 GiB) with request buffering
   off; no response buffering for `GET …/artifacts/…`.
7. Do not follow or issue redirects for agent paths (agents refuse them).

HAProxy example (OpenSSL; `ssl_c_der,sha2(256),hex` gives the header value):

```
frontend agents
    bind :443 ssl crt /etc/haproxy/agents.securityiq.corp.example.pem ca-file /etc/haproxy/device-ca.pem verify optional alpn http/1.1
    http-request deny if { path_beg /api/v1/agent-control/admin/ }
    http-request deny unless { path_beg /api/v1/agent-control/ }
    http-request del-header X-Client-Cert-Sha256
    http-request set-header X-Client-Cert-Sha256 %[ssl_c_der,sha2(256),hex] if { ssl_c_used } { ssl_c_verify 0 }
    http-request set-header X-Forwarded-For %[src]
    timeout client 75s
    default_backend securityiq_api
backend securityiq_api
    timeout server 75s
    server api1 10.20.1.10:8000
```

Then `AGENT_TRUSTED_PROXY_ADDRESSES=<the HAProxy host's address as the API sees it>`.
With another load balancer between the proxy and the API, the API sees that
load balancer's address: list it only if it passes the proxy's header
through unchanged and nothing else can reach it. Note that nginx's
`$ssl_client_fingerprint` is SHA-1 and cannot be used as the header value.

**Agent hostname and server TLS certificate:**

- DNS: `agents.securityiq.corp.example` → the proxy, resolvable from every
  pilot device (on and off VPN if the pilot includes remote laptops).
- Certificate from the internal PKI with that name in subjectAltName, server
  authentication EKU. The proxy sends the full chain (leaf + intermediates).
- `ca.pem` for the agents = the CA that issued it (root, or the issuing
  intermediate). Agents pin it and trust nothing else (`packaging/README.md`
  1a). Installers take `SERVER_URL=https://agents.securityiq.corp.example`.
- Renewing the server certificate under the same CA needs nothing on the
  devices; changing the CA needs a new `ca.pem` on every device first.

---

## 6. Start and check readiness

Start the API (`node dist/main` after `npm run build`, or the container).
At start-up it logs `agent-control readiness …` lines for every problem.

Before starting (CI or the deploy job), the same rules from the command line:

```bash
# with the API's environment loaded; PGURL adds the migration check
PGURL="$DATABASE_URL" node --experimental-strip-types --no-warnings \
  --import ./services/security-api/src/modules/agent-control/__selfcheck__/register.mjs \
  services/security-api/src/modules/agent-control/__selfcheck__/readiness.ts
```

Once it runs (this one also probes Blob storage, Key Vault and the device CA
for your tenant):

```bash
curl -sS "$API/readiness" -H "Authorization: Bearer $TOKEN"
```

```json
{ "ready": true, "checked_at": "…", "checks": [{ "check": "mtls", "ok": true }, …], "problems": [] }
```

`ready` is false while any problem has `"severity": "error"`. It checks: the
command-key provider is configured and not the dev file provider in
production; the device CA likewise (and a separate secret vault with a
Managed HSM); client certificates required and the proxy addresses present
and valid; `AGENT_APPROVAL_MAX_AGE_MINUTES` set; no dev-only flags
(`AUTH_MODE=dev`, `AGENT_REQUIRE_CLIENT_CERT=false`,
`AGENT_AZURE_KV_REQUIRE_HSM=false`, blob shared key, dev key files, public dev
secrets); storage reachable; all migrations applied; this tenant's command
key and device CA usable. `GET /health` is the plain liveness probe.

---

## 7. First fleet enrolment token

One reusable token per pilot wave and device group. Capability
`endpoint:agent_manage`. The token is shown **once**:

```bash
curl -sS -X POST "$API/enrolment-tokens" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"kind":"reusable","label":"pilot wave 1 linux","device_group":"pilot-linux","max_devices":10,"expires_in_days":14}'
```

```json
{ "id": "…", "token": "siq_…", "kind": "reusable", "device_group": "pilot-linux", "max_devices": 10, "expires_at": "…" }
```

Store `token` in the deployment tool's secret store (Intune, GPO file, …).
`device_group`: lowercase letters, digits, `.`, `_`, `-`. Expiry at most 90
days. List and review: `GET $API/enrolment-tokens`,
`GET $API/enrolment-tokens/<id>/uses`. Leaked: `POST $API/enrolment-tokens/<id>/revoke`
(stops new enrolments only).

Check a device after install: `GET $API/devices/<device id>` (`status`,
`deviceGroup`, heartbeat, certificates, policy).

---

## 8. First signed policy (tenant default, then per group)

Capability `agent_policy:publish`. Sections are keyed by module name
(`docs/agent/CONTRACTS.md`, "Policy sections"); unknown sections and unsafe
paths are refused. Each publish is a new, higher version signed by the
tenant's command key.

```bash
# tenant default: every device whose group has no policy of its own
curl -sS -X POST "$API/policies" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"sections":{"posture":{"interval_minutes":60}}}'

# one device group: replaces the default for devices enrolled with a "pilot-linux" token
curl -sS -X POST "$API/policies" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"device_group":"pilot-linux","sections":{"posture":{"interval_minutes":30},"telemetry":{}}}'
```

```json
{ "version": "2", "device_group": "pilot-linux", "sections": ["posture", "telemetry"], "devices_targeted": 4 }
```

`devices_targeted: 0` usually means a mistyped group. A group policy is a
complete policy, not an overlay: copy every section the group needs.
`GET $API/policies` lists versions; a device's
`GET $API/devices/<id>` shows `policy.latest` (its target), `applied` and
`errors`. Agents never take a lower version than they applied
(`policy.aheadOfTarget: true` then): to move a device to another group,
publish a new policy for that group.

---

## 9. Rule bundle and hash set

Capability `endpoint:agent_manage`. Raw bytes, streamed; the server computes
size and SHA-256 and signs at delivery. Versions are dotted numbers and must
increase per kind (a lower or equal version is refused, 409). Publish with
`platform=any&arch=any` unless a build is platform-specific (agents are only
announced arch `any`).

```bash
curl -sS -X POST "$API/artifacts/ARTIFACT_KIND_RULE_BUNDLE/2026.12.11.1?platform=any&arch=any" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/octet-stream' --data-binary @rule-bundle.json
curl -sS -X POST "$API/artifacts/ARTIFACT_KIND_HASH_SET/2026.12.11.1?platform=any&arch=any" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/octet-stream' --data-binary @hash-set.json
```

Formats: `agent/securityiq-agent/rules/prevent-bundles.md` and
`docs/agent/CONTRACTS.md` (prevent). Devices fetch on their next poll and
report `applied` or an error in `GET $API/devices/<id>` → `heartbeat.updateStatus`.

---

## 10. Command-key rotation

Capability `config:write` + `endpoint:agent_manage` (`PLATFORM_ADMIN`). One at
a time per tenant. The API creates a new EC-HSM key
`siq-command-key-<tenant>-r<suffix>` (needs `keys/create`), agents get a
signed notice, switch at `not_before` and accept the old key for 24 h more.

```bash
curl -sS -X POST "$API/command-key/rotations" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"not_before_in_seconds":3600}'
curl -sS "$API/command-key/rotations" -H "Authorization: Bearer $TOKEN"   # progress per device
```

Devices that never report the new key within 24 h of `not_before` are flagged
for re-enrolment (`commandKey.needsReenrolment` on the device). For the pilot,
rehearse a rotation once while all devices are online.

---

## 11. Lifecycle runbook (what was checked against the code)

1. **Token** (section 7).
2. **Enrol**: install with `SERVER_URL`, `ca.pem` and the token. The device
   appears in `GET $API/devices/<id>` with its group and a certificate.
3. **Policy** (section 8): `policy.applied` reaches the target version.
4. **Events**: telemetry lands in `security_event` (source `AGENT`); the
   device's posture report updates the endpoint's identity confidence.
5. **ISOLATE** through response actions and the eight gates:
   ```bash
   R=https://securityiq.corp.example/api/v1/response
   curl -sS -X POST "$R/actions" -H "Authorization: Bearer $ANALYST" -H 'Content-Type: application/json' \
     -d '{"actionType":"ISOLATE_ENDPOINT","targetType":"endpoint","targetId":"<device id>","automationLevel":"one_click_approve"}'
   curl -sS -X POST "$R/actions/<RESP-key>/approve" -H "Authorization: Bearer $APPROVER"     # another person
   curl -sS "$R/actions/<RESP-key>/preflight" -H "Authorization: Bearer $EXECUTOR"           # all gates passed?
   curl -sS -X POST "$R/actions/<RESP-key>/execute" -H "Authorization: Bearer $EXECUTOR"
   ```
   The identity gate needs the endpoint's identity confidence ≥ 75, which
   comes from the device's posture reports: wait for the first one. The agent
   must have a heartbeat newer than `AGENT_RESPOND_HEARTBEAT_MAX_AGE_SECONDS`
   with `respond` healthy, or the action is "approved but NOT enforced". The
   action stays `executing` until the agent's result (self-reported) moves it
   to `completed` or `failed`.
6. **Release** (new in round 11; the response catalogue has no release
   action yet, `proposals/control-plane-reversal-actions.md`):
   ```bash
   curl -sS -X POST "$API/devices/<device id>/reversals" -H "Authorization: Bearer $EXECUTOR" \
     -H 'Content-Type: application/json' -d '{"response_action_key":"<RESP-key of the ISOLATE>","reason":"false positive, confirmed with user"}'
   ```
   Needs `response:execute`; issues `RELEASE_ISOLATION` bound to that
   isolation (also `UNBLOCK_HASH`, `UNBLOCK_PROCESS`, `RESTORE_FILE` for the
   other reversible actions); audited. Result:
   `GET $API/devices/<id>/commands`. The device must be online.
6a. **Automatic quarantine** (decision 10; pilot policy
   `prevent.auto_quarantine.enabled: true`). Publishing a policy checks
   `prevent.auto_quarantine`: `enabled` and `include_archives` booleans,
   `min_severity` `high` or `critical`, `max_per_hour` 0–1000; unknown keys
   are refused (400). Each automatic action arrives as a `response_action`
   event (`automatic: true`, `command_id` `auto-<id>`; these are not server
   commands) and is recorded per device with the file, SHA-256 and
   detection: `GET $API/quarantines` (filters `device_id`, `outcome`, `q`)
   or `GET $API/devices/<id>/quarantines`. To restore a false positive:
   ```bash
   curl -sS -X POST "$API/devices/<device id>/quarantines/<quarantine id>/restore" -H "Authorization: Bearer $EXECUTOR" \
     -H 'Content-Type: application/json' -d '{"reason":"signed in-house tool, false positive"}'
   ```
   Needs `response:execute` and a reason (decision 11); audited
   (`agent.auto_quarantine_restore_issued`); only a quarantine id the device
   reported, once while a restore is open or done; the device must be
   online. The item shows the restore command and its status.
7. **Revoke** (lost or compromised device):
   `POST $API/devices/<id>/revoke` with `{"reason":"…"}`. All its calls are
   refused, certificates revoked, open commands closed and waiting response
   actions failed, the endpoint marked revoked. **Release isolation first**:
   a revoked device can no longer receive `RELEASE_ISOLATION` (the response
   carries a warning when the device last reported itself isolated).
8. **Re-enrol** the same machine: uninstall **with purge**
   (`packaging/README.md` section 7), then install with a **new** token
   (or a still-valid fleet token). It gets a new key, hence a new device id
   and endpoint record; the old key stays refused forever. Copy owner and
   criticality to the new endpoint record if they were set by hand.

---

## 12. Backups

| What | How | Why |
| --- | --- | --- |
| Postgres | Flexible Server automated backups, PITR ≥ 7 days (35 recommended), geo-redundant if the console needs it | devices, certificates, tokens (hashed), policies, commands, audit |
| Key Vault / Managed HSM | soft delete + purge protection (mandatory); Managed HSM: keep the **security domain** backup offline (it is created at activation); optional `az keyvault key backup` of the two keys to an offline store | losing the command key or CA key = every agent reinstalled |
| Device CA certificate | the PEM from step 1a, with the proxy config | rebuild the proxy |
| Blob | soft delete 14 days; versioning on `agent-artifacts` | release artefacts can be re-published at a higher version anyway |
| Proxy config, server TLS key | the platform's usual configuration backup | |

A restore of Postgres to an older point loses enrolments and policy versions
made since: devices that enrolled later must re-enrol, and the next policy
must be published at a version higher than any device applied.

---

## 13. What to monitor

| Signal | Where | Act when |
| --- | --- | --- |
| Readiness | `GET $API/readiness`, start-up log lines `agent-control readiness` | any error |
| Liveness | `GET /health` | not 200 |
| Silent devices | `device_agent.last_heartbeat_at` (or `GET $API/devices/<id>`) | older than 15 min for a pilot device |
| Agent health | `agent_heartbeat.module_health`, `spool_depth`, `events_dropped`, `cpu_percent`, `rss_bytes` | a module not `healthy`; events dropped; CPU > 2 % average or RSS > 150 MB |
| Authentication failures | API log `401 … agent-auth`, audit `agent.authentication_failed` | repeated for one device (stolen key?) or for all (proxy header lost) |
| Refused enrolments | audit `agent.enrolment_refused` | unexpected devices or tokens |
| Policy rejected | audit `agent.policy_rejected`, device `policy.errors` | any |
| Commands not finishing | audit `agent.command_expired`, `agent.command_deadline_passed`, `agent.command_result_ignored` | response actions failing |
| Certificates | `agent_certificate.not_after` of issued certificates | under 7 days left (renewal starts at 30 % left) |
| Key Vault | API errors mentioning Key Vault, vault metrics (latency, 429 throttling, 403) | any 403 (permission) or sustained throttling |
| Rotation | `GET $API/command-key/rotations` | devices flagged for re-enrolment |
| Rate limiting | 429 responses on agent paths at the proxy | sustained for one device |
| Storage | Blob 403/5xx in the API log; disk space (filesystem backend) | any |
| Event pipeline | `GET /api/v1/event-pipeline/status`; ingest `GET /status` | oldest pending message older than 2 minutes (NFR-04); any `queue_expired`; `natsConnected` or `clickhouseOk` false; `loss.totals` growing |
| ClickHouse | disk use, parts count, merges, query errors | disk above 70 %; insert errors in the ingest log |

## 14. Zero-trust access without VPN: access broker and app connectors

Decision 17 item 6, SME ZTA-01/02 and R16. Design and threat model:
`docs/agent/ZTA-BROKER.md`. Skip this section until the first internal
applications are agreed with IT (SME section 7).

### 14a. Where each part sits

| Part | Zone | Inbound | Outbound |
| --- | --- | --- | --- |
| `accessbroker` | **Its own internet-facing zone** (a dedicated VNet/subnet, nothing else in it) | TCP 443 from the internet (laptops), TCP 8443 from the connectors' egress addresses | TCP 443 to the agent hostname (`agents.securityiq.corp.example`, mTLS) only |
| `accessconnector` | Beside each group of internal apps (data centre, office, Azure VNet) | **None** | TCP 8443 to the broker; TCP 443 to the agent hostname; the app ports it serves |
| Control plane | Private (unchanged) | The broker's and connectors' mTLS calls arrive on the existing agent hostname | — |

The broker never needs a route into an internal network: it holds no target
dialer. Firewall the broker zone so that it can reach only the agent
hostname, and the connector so that it can reach only the broker, the agent
hostname and its apps.

Azure options, in order of preference:

1. **Two Azure Container Apps or AKS pods** in a dedicated subnet, one per
   availability zone, each with its own state volume (Azure Files), behind a
   **TCP pass-through** load balancer (Azure Standard Load Balancer). The broker
   terminates TLS itself; **do not put a TLS-terminating gateway or WAF in
   front** (Application Gateway, Front Door HTTP): it would break the
   client-certificate check.
2. **A small Linux VM scale set** (2 instances, B2s or D2s v5) with the
   broker as a systemd service, when containers are not yet operated there.
3. **Azure DDoS Network Protection** on the broker's public IP (T2 in the
   threat model); NSG allowing only 443 and 8443.

Sizing: the pilot load test (section 10 of the design) runs hundreds of
concurrent streams on one broker in a container; for People Tech (about
1,500 laptops) start with two brokers of 2 vCPU / 2 GB each; scale by
concurrent streams and bandwidth (the broker relays every byte).

### 14b. DNS and certificates

- Laptops dial a public name, for example `access.securityiq.example.com`
  (A record to the load balancer's public IP). Connectors may dial a second
  name, `connectors.securityiq.example.com`, on port 8443 (same or separate
  IP; a separate IP lets you allow only corporate egress addresses).
- Each broker generates its own ECDSA P-256 key and a **self-signed**
  certificate for the names given with `-names` at first start; the control
  plane records it and devices and connectors trust **exactly** that
  certificate from their signed policy. No public CA is involved and none
  should be added. With several brokers behind one name, each broker is a
  separate record with its own certificate, or the brokers share one state
  volume (one key) for the shared name: decide one model per deployment.
- Client certificates: laptops and connectors present their enrolment
  certificates (device CA, section 1a); the broker checks the fingerprint
  against its signed document inside the TLS handshake.

### 14c. Start a broker

1. Console, Access → Zero trust → Add an access broker: id, the address
   laptops dial (`access.securityiq.example.com:443`), the address
   connectors dial (`connectors.securityiq.example.com:8443`), withdrawal
   time (ZTA-02.2; default 60 s). Copy the enrolment token and registration
   code (shown once).
2. On the broker host:

   ```bash
   SECURITYIQ_ENROLMENT_SECRET=<token> SECURITYIQ_BROKER_CODE=<code> \
   accessbroker serve -server https://agents.securityiq.corp.example -ca /etc/securityiq/ca.pem \
     -state /var/lib/accessbroker -broker-id brk-in-1 \
     -names access.securityiq.example.com,connectors.securityiq.example.com \
     -listen :443 -connector-listen :8443 -health-listen 127.0.0.1:8449
   ```

   Run as an unprivileged user (grant `CAP_NET_BIND_SERVICE` for 443, or map
   443 at the load balancer to a high port), read-only root file system,
   only `/var/lib/accessbroker` writable. The secrets are needed only at the
   first start.
3. The console shows the broker `online` within one poll. Its health on the
   host: `curl -s http://127.0.0.1:8449/healthz` (503 when its signed
   document is stale: it then refuses every stream).

### 14d. Start a connector

1. Access → Apps: set the app's route to **Access broker**. Access → Zero
   trust → Add an app connector with the apps it serves; copy the token and
   code.
2. On a Linux host beside the apps (no inbound port is needed):

   ```bash
   SECURITYIQ_ENROLMENT_SECRET=<token> SECURITYIQ_CONNECTOR_CODE=<code> \
   accessconnector serve -server https://agents.securityiq.corp.example -ca /etc/securityiq/ca.pem \
     -state /var/lib/accessconnector -connector-id conn-blr-1
   ```

3. Run two connectors per app group (different hosts) for availability; the
   broker spreads streams over the live ones.
4. Access → Policy → Publish to devices: laptops receive the broker (kind
   `broker`) with its pinned certificate for the apps routed through it.

### 14e. Monitor

| Signal | Where | Act when |
| --- | --- | --- |
| Broker state | Access → Zero trust, `GET $API/access/brokers` | not `online`; `policy_version` not advancing |
| Connector state | `GET $API/access/connectors` (`state`, `last_health.brokers`) | `no_broker_link`, `config_stale` or offline |
| App availability | `GET $API/access/zta` (`apps[].available`) | false for an app routed through the broker |
| Refusals | Access → Access log; broker JSON log lines `"event":"access_attempt"` | spikes of `unknown_device`, `rate_limited`, connector `not_an_app` (a connector refusal means a broker asked for something it should not: investigate the broker) |
| Edge pressure | broker `last_stats.edge_refused`, `rate_limited` | sustained growth (scanning or flooding) |

### 14f. Before go-live (R16)

- Hardening review of the broker host and zone against `ZTA-BROKER.md` 4.4.
- Independent penetration test with the scope in `ZTA-BROKER.md` section 9
  (SEC-08), on a staging broker and connector.
- Agree the ZTA-02.2 withdrawal time with People Tech and set it per broker.

---

## Limits of the pilot set-up

- **Event pipeline**: with `AGENT_EVENT_STORE=postgres` everything stays in
  PostgreSQL; switch to `pipeline` (section 1d) before the rollout passes about
  50 laptops (decision 17).
- **One API instance.** The session wake-up is in memory per instance (other
  instances still deliver within the poll interval) and the filesystem
  backend is per machine; rate limits are per instance.
- Agent artefact uploads are refused (503) without an upload directory or
  Blob container; nothing else depends on them.
- Release of isolation is an agent-control admin route, not yet a gated
  response action (see 11.6).

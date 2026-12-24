# Identity: console sign-in with MFA, roles, API tokens and user-bound private access

Lane: idp · Decision 17 gap 2 · SME design v1.3 PLT-03, ZTA-02, section 7,
section 11 (SEC-05), appendix B.2 · 24 Dec 2026

People Tech and Quest Global sign in with **Microsoft Entra ID**. Everything
here is plain **OpenID Connect** (authorization code flow with PKCE, RFC 7636;
loopback redirect for native apps, RFC 8252), so Okta or any other compliant
provider works with the same code; only the claim used to prove MFA and the
role mapping differ, and both are configuration.

## 1. What the SME asks and where it is met

| SME | Requirement | Here |
| --- | --- | --- |
| PLT-03.1 | Console sign-in goes through the identity provider and is refused without MFA | Section 3 (`/auth/*`), section 4 (MFA check) |
| PLT-03.2 | Each role (administrator, analyst, auditor, viewer, IT operator) can use only its functions | Section 5 (role map onto the capability model) |
| PLT-03.3 | Logins written to the audit log | Section 7 |
| PLT-03.4/5 | Hash chain; write-once copy in production | Existing `audit_log` hash chain (unchanged); write-once copy is the release lane's job (DEPLOY-SERVER.md) |
| SEC-05 | MFA and role-based access to the console | Sections 3–5 |
| B.2 | "Each call needs a valid session or API token, and the minimum role shown" | Sections 3, 6 |
| B.2 | `/auth/config`, `/auth/login`, `/auth/callback`, `/auth/logout` | Section 3 |
| ZTA-02.1 | Access needs MFA sign-in and a healthy laptop | Section 8 (user access tickets) + existing posture checks at the gateway |
| ZTA-02.2 | Access withdrawn within [to agree] minutes when posture fails | Section 8.5 |
| ZTA-02.3 | Every attempt logged with user, laptop, application and decision | Section 8.6 |

## 2. Modes and fail-closed rules

`AUTH_MODE` has two values:

| Mode | Who uses it | Sign-in |
| --- | --- | --- |
| `oidc` (default; `entra` is accepted as an alias) | Every shared and production deployment | Identity provider only. Development tokens are refused |
| `dev` | **Local pilot and developer machines only** ("pilot mode") | The existing development sign-in (`POST /api/v1/auth/dev-login`, the seeded users) **and**, when configured, the identity provider |

Fail-closed rules, each enforced in code and covered by a test:

1. `AUTH_MODE` unset means `oidc`, not `dev`. The development sign-in is
   available only when `AUTH_MODE=dev` is set explicitly **and**
   `NODE_ENV` is not `production`. With `NODE_ENV=production`, `AUTH_MODE=dev`
   stops the API at start-up (the existing guard is kept and extended).
2. A missing or invalid OIDC configuration (issuer, client id, client
   secret, redirect URI, an `http://` issuer in production, an unreadable
   role map) disables sign-in: `/auth/config` reports
   `oidc.enabled: false` with the reason, `/auth/login` answers 503, and
   there is **no** fallback to development users.
3. Discovery or JWKS unreachable, a bad signature, wrong issuer or audience,
   expired token, nonce mismatch, missing MFA, or no SecurityIQ role: no
   session, an audit entry, and the browser goes back to the sign-in page
   with an error code. Never a partial session.
4. A user whose IdP claims map to no SecurityIQ role is refused
   (`no_role`). There is no default role.
5. Session cookies are `Secure`, `HttpOnly` and `SameSite=Strict` (the
   short sign-in transaction cookie is `SameSite=Lax`, because the identity
   provider's redirect back is a cross-site top-level navigation).
   `AUTH_COOKIE_SECURE=false` exists for `http://localhost` in pilot mode
   and is refused in production.

## 3. Console sign-in (authorization code + PKCE)

All four SME routes are served by the API at the root (not under
`/api/v1`), as B.2 names them. The console calls them with
`credentials: 'include'`.

```
browser            console (Next.js)          API /auth/*                    identity provider
   │  open console ──►│                            │                                │
   │                  │── GET /auth/config ───────►│ {oidc.enabled, provider_name,  │
   │                  │                            │  dev_login, mfa}               │
   │  click "Sign in with <provider>"              │                                │
   │──────────── GET /auth/login?return_to=/ ─────►│ state, nonce, PKCE verifier     │
   │                                               │ stored (10 min, single use);    │
   │◄─ 302 + siq_login cookie (binds this browser) │                                │
   │──────────────────────────── GET /authorize?response_type=code&code_challenge=…─►│
   │                                   user signs in, Conditional Access enforces MFA │
   │◄────────────────────────────────────────────── 302 /auth/callback?code&state ───│
   │──────────── GET /auth/callback ──────────────►│ state + siq_login cookie match  │
   │                                               │── POST /token (code, verifier) ►│
   │                                               │◄─ id_token ─────────────────────│
   │                                               │ verify signature (JWKS), iss,   │
   │                                               │ aud, exp, nonce; MFA; roles     │
   │◄─ 302 console + session cookie ───────────────│ session row; audit auth.login   │
   │  console calls /api/v1/... with the cookie and X-CSRF-Token                      │
```

| Route | Method | What it does |
| --- | --- | --- |
| `/auth/config` | GET, public | `{mode, oidc: {enabled, provider_name, reason?}, dev_login, mfa: {mode}, session: {idle_minutes, absolute_hours}}`. Never returns secrets |
| `/auth/login` | GET, public | Starts a sign-in. `return_to` must be a relative console path (`/…`, no `//`, no scheme); anything else becomes `/`. 302 to the provider's `authorization_endpoint` with `response_type=code`, `scope`, `state`, `nonce`, `code_challenge` (S256), and in `acrs` MFA mode the `claims` request for the authentication context |
| `/auth/callback` | GET, public | Completes it: refuses without a matching `siq_login` cookie (login CSRF), with a used or expired state, or with a provider `error`. Exchanges the code with the verifier (client secret by `client_secret_post`), validates the ID token, checks MFA, maps roles, creates the session, audits, 302 to the console |
| `/auth/logout` | POST, session + CSRF | Ends the session (row marked ended, cookie cleared), audits `auth.logout`. Answers `{ended: true, idp_logout_url?}`; the console then sends the browser to the provider's `end_session_endpoint` when there is one |
| `/auth/session` | GET | The signed-in user, roles, capabilities, the CSRF token and the session's expiry. 401 when there is no live session |
| `/auth/device-login` | GET, public | Browser leg of a device's private-access sign-in (section 8) |

### 3.1 ID token validation

Standard-library Node `crypto` only (no new dependency):

- The provider metadata comes from `<OIDC_ISSUER>/.well-known/openid-configuration`;
  its `issuer` must equal `OIDC_ISSUER` exactly. Cached 1 hour; keys
  (`jwks_uri`) cached 1 hour and refetched once on an unknown `kid`.
- `alg` must be in `OIDC_ALLOWED_ALGS` (default `RS256`; `ES256` and `PS256`
  accepted when listed). `none` and HMAC algorithms are always refused.
- `iss` = issuer, `aud` contains the client id (and `azp`, when present
  with several audiences, equals it), `exp` in the future, `nbf`/`iat` not
  more than 5 minutes ahead (clock skew), `nonce` equals the stored nonce.
- With `OIDC_EXPECTED_TID` set (Entra), `tid` must equal it, so a token from
  another Entra tenant is refused even for a multi-tenant app registration.

### 3.2 Sessions

Server-side, table `auth_session` (forced RLS). The cookie carries
`siqs1.<tenant id>.<32 random bytes>`; the server stores only its SHA-256.
The tenant part lets the API bind the tenant before the lookup (row-level
security stays forced); a forged tenant part simply finds nothing.

| Setting | Default | Range |
| --- | --- | --- |
| `AUTH_SESSION_IDLE_MINUTES` | 30 | 5–240. No request for this long ends the session |
| `AUTH_SESSION_ABSOLUTE_HOURS` | 12 | 1–24. Ends however active it is; the user signs in again (and passes MFA again, as the provider decides) |

`last_seen_at` is updated at most once a minute. An expired or ended
session answers 401; the expiry is audited once (`auth.session_expired`).
An administrator can end any session (`POST /api/v1/identity/sessions/:id/end`).

### 3.3 CSRF

Cookie-authenticated requests with an unsafe method (`POST`, `PUT`,
`PATCH`, `DELETE`) must carry `X-CSRF-Token` equal to the session's token
(returned by `/auth/session`, compared with its stored hash in constant
time) **and**, when the browser sends `Origin`, an origin in `WEB_ORIGIN`.
Bearer-token requests (API tokens, development tokens) are not
cookie-based and are not subject to it. `SameSite=Strict` is the second
layer.

## 4. MFA

The identity provider performs MFA; SecurityIQ **verifies the evidence in
the ID token** and refuses a sign-in without it (audit `auth.mfa_refused`,
console error `mfa_required`). `AUTH_MFA_MODE` picks the evidence:

| Mode | Passes when | Use with |
| --- | --- | --- |
| `amr` (default) | the `amr` claim contains one of `AUTH_MFA_VALUES` (default `mfa`) | Okta (`amr: ["mfa", "pwd", …]`), most OIDC providers, Entra tokens that carry `amr` |
| `acr` | `acr` equals one of `AUTH_MFA_VALUES` | Providers that express MFA as an ACR value (e.g. `http://schemas.openid.net/pape/policies/2007/06/multi-factor`, Okta `urn:okta:loa:2fa:any`) |
| `acrs` | the `acrs` claim contains one of `AUTH_MFA_VALUES` (e.g. `c1`) | **Entra authentication context** (recommended for Entra, section 9.5). `/auth/login` asks for it with `claims={"id_token":{"acrs":{"essential":true,"values":["c1"]}}}` |

There is no "off" value. A token that lacks the configured claim is a
refusal, never a pass.

Two layers for Entra, both required for production:

1. **Conditional Access** requires MFA for the SecurityIQ app (section 9.5):
   a user who cannot pass MFA never gets a token.
2. **The API checks the claim** (`acrs: c1`, or `amr: mfa`): a token from a
   misconfigured or bypassed policy (e.g. a CA exclusion) is still refused.

## 5. Roles

### 5.1 SME roles onto the capability model

Handlers keep checking **capabilities**, never role names
(`common/auth/capabilities.ts`). The SME's five roles are roles in that
model; four roles are new (`ADMINISTRATOR`, `ANALYST`, `RESPONSE_APPROVER`,
`VIEWER`) and two reuse existing roles:

| SME role | SecurityIQ role | Can (B.2 and the console) | Cannot |
| --- | --- | --- | --- |
| Administrator | `ADMINISTRATOR` (new) | Users and roles, configuration, integrations, agent policy publishing, agent rollout, enrolment tokens, device revoke, API tokens, read and verify the audit log | Issue, approve or execute response actions; approve rules, policies or exceptions; edit device data |
| Analyst | `ANALYST` (new) | Everything a viewer can, cases, dispositions, propose and **execute** response actions, live queries, malware scans, low-risk agent commands | Approve (no role holds both `response:approve` and `response:execute`); forensic collection (incident response, `ENDPOINT_SECURITY`); policy, users, audit log |
| Analyst who approves ("a second analyst", B.2) | `RESPONSE_APPROVER` (new, app role `SecurityIQ.ResponseApprover`) | Approve another person's high-impact action (`response:approve`) and read the context | Execute; approve their own proposal (the approval checks identity) |
| IT operator | `IT_OPERATIONS` (existing) | Device inventory and data edits, agent rollout, view-only remote assistance, response execution of approved actions, BitLocker recovery-key requests and the one view after a second person approved (`bitlocker:recover`, decision 17) | Approve; audit log |
| Auditor | `COMPLIANCE_AUDIT` (existing) | Read everything evidential, **read and verify the audit chain**, reports | Change anything |
| Viewer | `VIEWER` (new) | Devices, alerts, cases, response history, policies, compliance, reports (read) | Change anything; the audit log (B.2: auditors and administrators only) |

Why the approver is a separate role: the existing RBAC pins that **no role
holds both `response:approve` and `response:execute`**
(`endpoint-management-rbac.spec.ts`), a separation-of-duties rule this lane
keeps. A person can hold both `ANALYST` and `RESPONSE_APPROVER` (two app
roles); they still cannot approve their own proposal, because
`assertSeparationOfDuties` compares identities.

The existing roles (SOC analyst, endpoint security, CISO, detection
engineer, business owner, …) stay available as mapping targets, so the
compendium personas keep working.

`bitlocker:recover` (decision 17, `BITLOCKER-RANSOMWARE.md` 2.5) is held
by `IT_OPERATIONS` and `ENDPOINT_SECURITY` only, never with
`response:approve` (`bitlocker-rbac.spec.ts`): a recovery password is shown
once to the requester after another person approved, with a reason, a rate
limit and an audit record.

### 5.2 `rule:approve` (open gap from the soc lane)

No role held `rule:approve`, so no detection rule could be activated.
**Decision: `DETECTION_ENGINEER` gets `rule:approve`.** Reasons:

- Activating a rule is a detection-quality decision; administrators run the
  platform and are not the right reviewers of rule logic (SEC-09:
  separation of duties between the people who write and who release).
- Separation of duties is enforced **by identity**, not by role:
  `RulesService.transition` calls `assertSeparationOfDuties` with the
  rule's author, so a detection engineer can never activate their own
  rule. Peer review by a second detection engineer is the standard
  workflow, and the 30-sample shadow gate and FPR threshold still apply.
- `ADMINISTRATOR` deliberately does not get it, so one administrator
  account cannot author content through another role and approve it.

The SME role list has no detection engineer; People Tech maps an IdP group
or the app role `SecurityIQ.DetectionEngineer` to it (section 5.3).

### 5.3 Mapping IdP claims to roles

`AUTH_ROLE_CLAIMS` (default `roles,groups`) names the ID-token claims read;
each value is looked up in `AUTH_ROLE_MAP`. The union of the mapped roles
is the user's role set; no match means refusal (`no_role`).

Default map (Entra **app roles**; the value is what the app role's "Value"
field holds, see section 9.3):

| Claim value | Role |
| --- | --- |
| `SecurityIQ.Administrator` | `ADMINISTRATOR` |
| `SecurityIQ.Analyst` | `ANALYST` |
| `SecurityIQ.ITOperator` | `IT_OPERATIONS` |
| `SecurityIQ.Auditor` | `COMPLIANCE_AUDIT` |
| `SecurityIQ.Viewer` | `VIEWER` |
| `SecurityIQ.DetectionEngineer` | `DETECTION_ENGINEER` |
| `SecurityIQ.ResponseApprover` | `RESPONSE_APPROVER` |

`AUTH_ROLE_MAP` replaces the default. It is JSON, e.g.
`{"SecurityIQ.Analyst":"ANALYST","3f0c…-group-object-id":"VIEWER"}`, or the
short form `value=ROLE;value=ROLE`. Unknown target roles stop the API at
start-up (a typo must not silently grant nothing or the wrong thing).
`AUTH_ROLE_MAP_MERGE=true` adds entries to the default instead of
replacing it.

Entra **group overage**: a user in more than 200 groups gets no `groups`
claim (only `_claim_names`). SecurityIQ does not call Microsoft Graph, so
such a user maps through app roles only. Use app roles (recommended) or
"Groups assigned to the application" (section 9.4).

The roles are refreshed at every sign-in and stored on the `app_user` row
(`external_id` = the provider's `oid`, or `sub` when there is no `oid`).
The principal's user id is the `app_user` id, stable across sign-ins, so
the existing two-person and separation-of-duties checks (proposer ≠
approver, author ≠ approver, break-glass two distinct approvers) compare
real people.

## 6. API tokens (automation)

B.2 accepts "a valid session or API token". Minimal and strict:

- Created by a holder of `api_token:manage` (administrators) in the console
  (Identity → API tokens) or `POST /api/v1/identity/api-tokens`
  `{name, scopes[], expires_in_days}`.
- **Scoped**: `scopes` are capabilities, each one the creator holds
  themselves (no escalation). Never allowed in a token: approval and
  break-glass capabilities (`*:approve`, `response:breakglass`), `user:write`,
  `role:write`, `api_token:manage`, `agent_ingest:write` (human decisions stay
  with humans).
- **Expiring**: 1–`API_TOKEN_MAX_DAYS` days (default 30, maximum 90). No
  token without an expiry.
- **Hashed at rest**: `siqat1.<tenant id>.<32 random bytes>`, shown once;
  the server stores its SHA-256 and the first 12 characters for display.
- **Only its scope**: a token reaches only routes guarded by a capability in
  its scope. Routes guarded by no capability (readable by any signed-in
  user) are refused for tokens, so a token never sees more than it was
  given.
- **Audited**: `api_token.created`, `api_token.revoked` and every refused
  use of a revoked or expired token (`api_token.refused`); `last_used_at`
  is kept on the row.

## 7. Audit

All in the existing hash-chained `audit_log` (`AuditService.append`):

| Action | When | Actor |
| --- | --- | --- |
| `auth.login` | Session created | user id; payload: email, roles, mfa evidence (claim name and matched value), session id |
| `auth.login_failed` | Bad state, provider error, token exchange or validation failure | the email from a validated token, else `anonymous`; payload: reason code |
| `auth.mfa_refused` | Valid token without MFA evidence | user email; payload: mode, the claim names present (not their values) |
| `auth.no_role` | Valid token, MFA passed, no mapped role | user email |
| `auth.logout` | `/auth/logout` | user id |
| `auth.session_expired` | Idle or absolute timeout found | user id |
| `auth.session_ended` | An administrator ended a session | administrator |
| `auth.dev_login` | Development sign-in (pilot mode) | user id |
| `api_token.created` / `.revoked` / `.refused` | Section 6 | creator / revoker / `api-token:<id>` |
| `access_ticket.issued` / `.refused` / `.revoked` | Section 8 | user id / user email / administrator |

## 8. Zero-trust access bound to the IdP user (ZTA-02)

### 8.1 Before

The gateway (ZTNA-SWG-DESIGN.md 3.3) decided per connection on the
**device** (certificate, group, isolation, heartbeat, posture) and the
**local users the agent reports**. The user was whoever was logged in on
Windows; there was no MFA and no IdP identity.

### 8.2 The access ticket

After an IdP sign-in **with MFA** in the user's browser, the control plane
issues an **access ticket**: an opaque 256-bit random value, bound to the
device and its current certificate, valid `ACCESS_TICKET_MINUTES` (default
240, range 15–720). The server stores its SHA-256 with the user, the user's
IdP role/group values, the MFA evidence and the expiry (`access_user_ticket`,
forced RLS).

The ticket's authority lives in the **command-key-signed access policy
document**, not in the ticket: each device row of the document lists the
live tickets for that device (`user_tickets: [{sha256, user, groups, mfa,
cert_sha256, expires_at}]`). So:

- The gateway needs no new key: it already verifies the document.
- Revocation (user signs out of private access, administrator revokes, user
  disabled, device revoked) takes effect at the next document, within 10
  seconds of polling, and open connections are re-decided then.
- A ticket copied to another device is useless: it is listed only under the
  device it was issued to, and only for that device's certificate.

Why not a self-contained signed ticket: it would need a second signed
format, its own revocation list, and it could outlive a revoked device by
its whole lifetime. The document already carries the device's state and
expires after 15 minutes (fail closed).

### 8.3 Getting a ticket: loopback sign-in (RFC 8252)

The agent runs as a service and cannot open a browser itself, so the user
starts it in the browser. The `access` module's loopback HTTP listener
(`127.0.0.1:3128`, the same one that serves the PAC file) serves:

| Path | What |
| --- | --- |
| `GET /signin` | Starts a sign-in: makes `state` and a PKCE verifier, asks the control plane `POST access-user/start {code_challenge, state, redirect_uri: "http://127.0.0.1:3128/signin/callback"}` over mTLS (signed request), 302 to the returned `signin_url` |
| `GET /signin/callback?code&state` | Checks `state`, redeems `POST access-user/redeem {request_id, code, code_verifier}` over mTLS, keeps the ticket **in memory only**, shows "Signed in as …" |
| `GET /signin/status` | JSON: signed in or not, user, expiry (no ticket value) |
| `POST /signin/logout` | Forgets the ticket and asks the control plane to revoke it (`access-user/logout`) |

```
user's browser          agent (loopback)            control plane                 IdP
  │ GET 127.0.0.1:3128/signin ►│── start (mTLS, PKCE challenge) ─►│                  │
  │◄── 302 signin_url ─────────│◄─ {request_id, signin_url} ──────│                  │
  │── GET /auth/device-login?request=… ─────────────────────────►│ OIDC + PKCE       │
  │◄─ 302 authorize ──────────────────────────────────────────────│──────────────────►│
  │   MFA                                                                             │
  │── /auth/callback ────────────────────────────────────────────►│ token, MFA check  │
  │◄─ 302 http://127.0.0.1:3128/signin/callback?code&state ───────│ one-time code     │
  │── GET /signin/callback ───►│── redeem (mTLS, code, verifier) ►│ ticket issued     │
  │◄── "Signed in as …" ───────│◄─ {ticket, user, expires_at} ────│ audit             │
```

Properties:

- **MFA is mandatory** for a ticket, whatever `AUTH_MFA_MODE` the console
  uses: the same MFA check runs; a sign-in without MFA redirects to the
  loopback with `error=mfa_required` and issues nothing (audited
  `access_ticket.refused`).
- **Phishing-resistant delivery**: the one-time code is delivered by a
  redirect to `127.0.0.1` **on the browser's own machine**. A user tricked
  into opening another device's `signin_url` sends the code to their own
  loopback, not to that device; and the code is useless without the PKCE
  verifier that only the starting agent holds, presented over that
  device's mTLS. The control plane accepts only `http://127.0.0.1:<port>/…`
  and `http://[::1]:<port>/…` redirect URIs from the agent.
- The sign-in request lives 10 minutes, the code 2 minutes, each single
  use. The redeem must come from the same device and certificate that
  started it.
- The browser sees the code, never the ticket. The ticket stays in the
  agent's memory (an agent restart means signing in again: fail closed).
- The agent remains standard-library Go (`net/http`, `crypto/rand`,
  `crypto/sha256`). The new runtime capability is `module.UserSignIn`
  (CONTRACTS.md).

### 8.4 What the gateway checks per connection

The agent sends the ticket on every tunnel stream (`X-Siq-Access-Ticket`,
inside the device's TLS 1.3 connection to the gateway; never logged). Rules
gain four optional fields:

| Rule field | Meaning |
| --- | --- |
| `idp_users` | IdP user names (UPN/email, case-insensitive) or object ids allowed by this rule |
| `idp_groups` | IdP role/group values (Entra app role values or group object ids) allowed by this rule |
| `require.idp_user` | The connection must carry a live ticket for this device (any user) |
| `require.mfa` | The ticket's sign-in passed MFA (always true for tickets issued here; kept so a rule states it) |
| `require.max_posture_age_seconds` | The latest posture report must be at most this old (30–604800; default 7 days as before) |

A rule with any of `idp_users`, `idp_groups`, `require.idp_user` or
`require.mfa` is an **IdP rule**. The decision order (additions in bold):

1. document missing or expired → `policy_stale`
2. device unknown or certificate not listed → `unknown_device`
3. not an app / wrong gateway / device isolated → as before
4. for each rule of the app, by priority, whose device group and local
   users match:
   - **IdP rule, no live ticket presented** → an `allow` rule is skipped
     (remember `user_signin_required`); a `deny` rule **applies** (a deny
     for named users must not be escaped by not signing in)
   - **IdP rule, ticket's user/groups do not match** → skipped (remember
     `user_not_permitted`)
   - `deny` → `rule_deny`
   - state too old → `posture_stale`; unhealthy agent → `agent_unhealthy`;
     **posture older than `max_posture_age_seconds`** → `posture_stale`;
     critical posture failures → `posture_failed`
   - **`require.mfa` and the ticket has no MFA** → `mfa_required`
   - allow
5. **no rule allowed and an IdP rule needed a sign-in** →
   `user_signin_required`; **a ticket was presented but matched no IdP
   rule** → `user_not_permitted`; otherwise `no_matching_rule`

A live ticket means: its SHA-256 is listed under this device, its
`cert_sha256` equals the presented certificate, and its `expires_at` is
in the future at the gateway's clock.

The document format becomes `securityiq.access-policy/v2` **only when an
enabled rule is an IdP rule**. A v1-only gateway refuses a v2 document
(and so every connection: `policy_stale`) instead of ignoring the IdP
fields, which would have allowed what the rule meant to restrict. Without
IdP rules the document stays v1, byte-for-byte as before.

### 8.5 Withdrawal when posture fails

The gateway re-decides **every open connection** whenever a new document
arrives (every 10 s) and closes those now denied (`revoked_by_policy`).
Posture comes from the agent's posture reports, so the worst-case
withdrawal time after a laptop falls out of compliance is:

`posture report interval (agent policy posture.interval) + one document
poll (10 s) + document build`

and, if the agent stops reporting, `max_posture_age_seconds` (rule) or
`max_state_age_seconds` (heartbeat, default 300 s). The ZTA-02 "[to agree]
minutes" is therefore set per rule and by the posture interval; we
recommend `posture.interval` 5 minutes and `max_posture_age_seconds` 900
for the People Tech pilot (withdrawal within about 5 minutes, at most 15
if reports stop). Isolation, ticket revocation and device revocation take
effect within one poll.

### 8.6 Logging

The gateway's `access_connection` event (the authoritative record) gains
`raw_event.user` (the ticket's IdP user, when one was presented and live),
`raw_event.mfa` and `raw_event.ticket` (the first 12 hex characters of the
ticket's SHA-256, to correlate with `access_ticket.issued`; never the
ticket). With the existing `client_device_id`, `app_id`, `decision` and
`reason`, every attempt names user, laptop, application and decision
(ZTA-02.3).

### 8.7 Limits (honest)

- **Shared loopback proxy on multi-user machines.** The access module
  serves all local users; the ticket in the agent's memory is the last one
  issued on that device. On a multi-user host (terminal server) two
  people share one ticket. People Tech laptops are single-user; for
  shared hosts do not use IdP rules, or require a local-user match
  (`users`) as well.
- Tickets are bound to the device certificate; a certificate renewal ends
  them (the user signs in again).
- The gateway still accepts a document for 15 minutes when the control
  plane is unreachable; a ticket revoked during an outage stays usable
  until the document expires (as isolation does today).
- No step-up per application yet (one MFA sign-in per ticket lifetime).

## 9. Microsoft Entra ID set-up for People Tech (step by step)

Done by a People Tech Entra administrator (Application Administrator for
steps 1–4, Conditional Access Administrator for step 5).

### 9.1 Register the application

1. Entra admin center → **Identity → Applications → App registrations →
   New registration**.
2. Name: `SecurityIQ Console`. Supported account types: **Accounts in this
   organizational directory only (single tenant)**.
3. Redirect URI: platform **Web**,
   `https://securityiq.peopletech.example/auth/callback` (the console
   host; the API serves `/auth/*` behind the same name). Add the pilot
   host too if it differs. Register.
4. Note the **Application (client) ID** → `OIDC_CLIENT_ID` and the
   **Directory (tenant) ID** → `OIDC_EXPECTED_TID`; the issuer is
   `https://login.microsoftonline.com/<tenant id>/v2.0` → `OIDC_ISSUER`.
5. **Authentication**: front-channel logout URL may stay empty; leave
   "ID tokens" and "Access tokens" (implicit grant) **unchecked** (we use
   the code flow). Optional post-logout redirect: the console URL →
   `OIDC_POST_LOGOUT_REDIRECT_URI`.

### 9.2 Client credential

**Certificates & secrets → Client secrets → New client secret**, 6 or 12
months. Store the value in the server's vault and mount it as a file:
`OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc-client-secret`. Never in an
environment file in git. Put the expiry in the operations calendar.

### 9.3 App roles

**App roles → Create app role**, seven times, "Allowed member types:
Users/Groups", "Enable this app role":

| Display name | Value | Description |
| --- | --- | --- |
| SecurityIQ Administrator | `SecurityIQ.Administrator` | Platform administration |
| SecurityIQ Analyst | `SecurityIQ.Analyst` | Alerts, investigations, response |
| SecurityIQ IT Operator | `SecurityIQ.ITOperator` | Devices, patching, agent rollout |
| SecurityIQ Auditor | `SecurityIQ.Auditor` | Read-only plus audit log |
| SecurityIQ Viewer | `SecurityIQ.Viewer` | Read-only |
| SecurityIQ Detection Engineer | `SecurityIQ.DetectionEngineer` | Author and peer-approve detection rules |
| SecurityIQ Response Approver | `SecurityIQ.ResponseApprover` | Second person who approves high-impact response actions |

Then **Enterprise applications → SecurityIQ Console → Properties →
Assignment required? = Yes**, and **Users and groups → Add assignment**:
assign People Tech security groups (e.g. `SG-SIQ-Analysts`) to the roles.
Assignment required means an unassigned user cannot even get a token.

App role values arrive in the ID token's `roles` claim; the default
`AUTH_ROLE_MAP` already maps them.

### 9.4 Group claims (optional; for private-access rules)

For access rules by group (section 8.4), **Token configuration → Add
groups claim → Groups assigned to the application**, ID token: **Group
ID**. Groups then arrive as object ids in `groups`; use those ids in
`idp_groups`, or map them to roles in `AUTH_ROLE_MAP`. "Groups assigned
to the application" avoids the 200-group overage.

Optional claims (Token configuration → Add optional claim → ID):
`email`, `upn` (display), `acrs` (section 9.5), `ctry` not needed.

### 9.5 Conditional Access: require MFA

1. **Protection → Conditional Access → Authentication contexts → New**:
   ID `c1`, name `SecurityIQ console`, "Publish to apps" checked.
2. **Policies → New policy** `SecurityIQ – require MFA`:
   - Users: the SecurityIQ groups (or All users; exclude only the two
     break-glass accounts).
   - Target resources: **Cloud apps → Select → SecurityIQ Console**, and a
     second policy (or the same one) for **Authentication context → c1**.
   - Grant: **Require authentication strength → Multifactor
     authentication** (or "Phishing-resistant MFA" when FIDO2/Windows Hello
     is rolled out).
   - Session: Sign-in frequency **12 hours** (matches
     `AUTH_SESSION_ABSOLUTE_HOURS`).
   - Enable policy: **Report-only** for a day, check the sign-in logs, then
     **On**.
3. Server: `AUTH_MFA_MODE=acrs`, `AUTH_MFA_VALUES=c1`. The API asks for
   `c1` at every sign-in and refuses a token without `acrs: ["c1"]`.

If authentication context is not available in the tenant's licence, use
`AUTH_MFA_MODE=amr` and verify with a test sign-in that the ID token
carries `amr` with `mfa` (Entra includes `amr` in tokens from the v1.0
endpoint; check with the test sign-in before go-live: the console shows
the refusal reason, and `auth.mfa_refused` lists the claim names that
arrived).

### 9.6 Verify

1. Sign in as a user in `SG-SIQ-Viewers` with MFA: the console opens with
   the viewer's menu; `GET /api/v1/admin/audit` answers 403.
2. Sign in as a user excluded from the CA policy (test account): refused,
   `mfa_required`; Identity → Sign-ins shows `auth.mfa_refused`.
3. Sign in as an unassigned user: Entra refuses (assignment required).
4. Sign out: the session is gone (`/auth/session` 401) and the provider's
   sign-out page appears.

### 9.7 Okta (same code)

Create an OIDC **Web** app integration with the redirect URI above, grant
type Authorization Code (PKCE on), assign groups; add a **groups** claim to
the ID token (filter `SecurityIQ.*`) and set
`AUTH_ROLE_CLAIMS=groups`, `AUTH_MFA_MODE=amr`, `AUTH_MFA_VALUES=mfa`, and an
authentication policy requiring two factors for the app.

## 10. Server configuration (summary)

| Variable | Default | Notes |
| --- | --- | --- |
| `AUTH_MODE` | `oidc` | `dev` only in pilot mode; refused in production |
| `AUTH_TENANT` | `default` | SecurityIQ tenant slug the IdP users belong to |
| `OIDC_ISSUER` | — | Required; `https://` in production |
| `OIDC_CLIENT_ID` | — | Required |
| `OIDC_CLIENT_SECRET_FILE` / `OIDC_CLIENT_SECRET` | — | Required (file preferred) |
| `OIDC_REDIRECT_URI` | — | Required; exactly as registered |
| `OIDC_SCOPES` | `openid profile email` | `openid` is always included |
| `OIDC_PROVIDER_NAME` | `your organisation` | Sign-in button label |
| `OIDC_EXPECTED_TID` | — | Entra tenant id; recommended |
| `OIDC_ALLOWED_ALGS` | `RS256` | Comma list of RS256, PS256, ES256 |
| `OIDC_POST_LOGOUT_REDIRECT_URI` | — | Sent to `end_session_endpoint` |
| `AUTH_MFA_MODE` / `AUTH_MFA_VALUES` | `amr` / `mfa` | Section 4 |
| `AUTH_ROLE_CLAIMS` / `AUTH_ROLE_MAP` / `AUTH_ROLE_MAP_MERGE` | `roles,groups` / section 5.3 / `false` | |
| `AUTH_SESSION_IDLE_MINUTES` / `AUTH_SESSION_ABSOLUTE_HOURS` | 30 / 12 | |
| `AUTH_COOKIE_SECURE` / `AUTH_COOKIE_SAMESITE` | `true` / `strict` | `false` refused in production |
| `AUTH_CONSOLE_URL` | first `WEB_ORIGIN` | Where the browser goes after sign-in |
| `AUTH_PUBLIC_URL` | origin of `OIDC_REDIRECT_URI` | Base of `signin_url` for devices |
| `ACCESS_TICKET_MINUTES` | 240 | 15–720 |
| `API_TOKEN_MAX_DAYS` | 30 | 1–90 |

## 11. Local pilot and CI

- **Owner's own testing** (unchanged): the local pilot runs `AUTH_MODE=dev`,
  so the sign-in page still lists the pilot users and signs in without a
  password. Only on the pilot machine; the API refuses this in production.
- **Identity provider in the pilot (optional)**: set `SIQ_OIDC_ISSUER`,
  `SIQ_OIDC_CLIENT_ID`, `SIQ_OIDC_CLIENT_SECRET` before `local-pilot up`
  (e.g. a People Tech test app registration with redirect URI
  `http://localhost:8000/auth/callback`): the sign-in page then shows both.
- **CI**: `deploy/local-pilot/ci/test-idp.mjs` is a small OIDC provider for
  tests only (discovery, JWKS, authorize, token; users with and without
  `mfa` in `amr`, in and out of groups). It runs on the CI runner, is
  never copied into an image, and its pages carry no product names.
  `deploy/local-pilot/ci/scope-idp.mjs` proves, against the running pilot
  with the real agent: sign-in without MFA refused; with MFA works; role
  mapping limits functions; logout ends the session; audit entries exist;
  an API token works only for its scope; access to a private app needs the
  IdP user with MFA and a healthy device.

# Lane idp: design (decision 17 gap 2, SME PLT-03 and ZTA-02)

The full design is `docs/agent/IDENTITY.md`. `endpoints.tsv` has no `idp`
rows; the endpoints below come from SME appendix B.2 and ZTA-02.

| Endpoint | Data source | New |
| --- | --- | --- |
| `GET /auth/config` | Server configuration (no secrets) | yes |
| `GET /auth/login` | `auth_login_request` (state, nonce, PKCE) | yes, table |
| `GET /auth/callback` | Identity provider token endpoint + JWKS; `app_user`, `auth_session`, `audit_log` | yes, table |
| `POST /auth/logout` | `auth_session`, `audit_log` | yes |
| `GET /auth/session` | `auth_session` | yes |
| `GET /auth/device-login` | `access_signin_request` → OIDC | yes, table |
| `GET /api/v1/identity/config` | configuration, role map, RBAC matrix of the SME roles | yes |
| `GET /api/v1/identity/sessions`, `POST …/:id/end` | `auth_session` | yes |
| `GET/POST /api/v1/identity/api-tokens`, `POST …/:id/revoke` | `api_token` | yes, table |
| `GET /api/v1/identity/access-tickets`, `POST …/:id/revoke` | `access_user_ticket` | yes, table |
| `GET /api/v1/identity/sign-ins` | `audit_log` (`auth.*`, `api_token.*`, `access_ticket.*`) | yes |
| `POST /api/v1/agent-control/access-user/{start,redeem,logout}` | agent (mTLS + request signature); `access_signin_request`, `access_user_ticket` | yes |
| `POST /api/v1/agent-control/access-gateway/session` | adds live tickets and IdP rule fields (format v2 when needed) | changed |

Agent: `access` module loopback `/signin` flow and the
`X-Siq-Access-Ticket` header; runtime capability `module.UserSignIn`.
Gateway: ticket check in `accesspolicy.Decide`.
CI proof: `deploy/local-pilot/ci/scope-idp.mjs` with the CI-only OIDC
provider `deploy/local-pilot/ci/test-idp.mjs`.

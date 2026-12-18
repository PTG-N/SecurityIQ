# Scope lane agentctl: agent control and guardrails

`endpoints.tsv` has no rows for this lane: the owner asked for new
capability ("full agent control features and guardrails"), not for listed
incumbent endpoints. The design is `docs/agent/AGENT-CONTROL-GUARDRAILS.md`.

New API routes (all under `api/v1/agent-guard`, data from SecurityIQ tables
and agent events only; `deploy/local-pilot/ci/scope-agentctl.mjs` calls every
GET and checks the shape):

| Route | Capability | Data source |
| --- | --- | --- |
| `GET settings`, `PUT settings` | `endpoint:read` / `endpoint:agent_manage` | `agent_guard_setting`, hard limits in code |
| `GET decisions` | `audit:read` or `endpoint:read` | `agent_guard_decision` |
| `GET protected-assets`, `POST`, `POST :id/remove` | read / `endpoint:agent_manage` (removal two-person) | `agent_protected_asset`, `endpoint.tags` |
| `GET requests`, `POST requests`, `POST requests/:id/approve`, `.../reject` | `endpoint:agent_manage` / `response:approve` | `agent_guard_request` (two-person) |
| `GET kill-switches` | `endpoint:read` | `agent_guard_kill_switch` |
| `GET safe-mode`, `POST safe-mode` | read / `endpoint:agent_manage` | `agent_guard_safe_mode`, SET_SAFE_MODE commands |
| `GET modules`, `PUT modules` | read / `endpoint:agent_manage` | `agent_guard_module_toggle`, heartbeat module health |
| `GET devices/:id/guard` | `endpoint:read` | heartbeat, latest `agent_health` `guard_state` |
| `GET breakers`, `POST breakers/reset` | read / `endpoint:agent_manage` | `agent_health` `circuit_breaker` events, RESET_CIRCUIT_BREAKER |
| `GET uninstall-tokens` | `endpoint:agent_manage` | `agent_uninstall_token` |
| `GET rollouts`, `POST rollouts`, `POST rollouts/:id/{pause,resume,halt,rollback}` | read / `endpoint:agent_manage` | `agent_rollout`, `agent_artifact_release`, heartbeats |
| `GET pins`, `PUT pins` | read / `endpoint:agent_manage` | `agent_version_pin` |
| `GET tamper` | `endpoint:read` | `agent_tamper` events, alerts |

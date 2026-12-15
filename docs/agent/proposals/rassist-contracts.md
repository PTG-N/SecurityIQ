# Proposal: contract changes for remote assistance

Lane: rassist · Status: applied in batch D2 by the rassist lane, authorised
for core-style contract commits in this batch (decision 14, as batches Z, F1,
F2, F3) · Design: `docs/agent/REMOTE-ASSISTANCE.md`

Each item lands in its own commit with its proto change, docs and tests.

## 1. Event types (schema 2.7.0)

| Type | Required payload | Meaning |
| --- | --- | --- |
| `assist_session_consent` | `command_id` (the START command) | The user's answer: `raw_event.outcome` `accepted` \| `declined` \| `timeout` \| `no_user` \| `error` |
| `assist_session_start` | `command_id` | The stream to the relay is open and the indicator is shown |
| `assist_session_end` | `command_id` | `raw_event.reason` `user_stop` \| `technician_end` \| `expired` \| `relay_closed` \| `policy_disabled` \| `agent_stop` \| `helper_exited` \| `error`, `duration_ms`, `frames`, `bytes` |

All three also carry `raw_event.session_id`, `technician`, `relay_id`. They
are essential (never shed). Server: `wire/events.ts`.

## 2. Commands (proto 27, 28) and parameter kinds

| Command | Params | Approval at the agent | Reversed by |
| --- | --- | --- | --- |
| `START_ASSIST_SESSION` | `sessionId` (catalog_id), `relayId` (catalog_id), `technician` (principal), `reason` (display_text), `ticket` (display_text, optional), `endsAt` (unix_time) | no (the control plane can require a second person) | `END_ASSIST_SESSION` |
| `END_ASSIST_SESSION` | `sessionId` (catalog_id) | no (it only ends a session) | — |

New kinds, both inert text that is displayed and never interpreted:

- `principal`: an e-mail-like account name, `^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}$`.
- `display_text`: 1–200 Unicode code points; letters, marks, numbers,
  spaces and the punctuation `.,:;!?'"()[]/#&+-_@%*=`; no control, format
  (bidirectional override) or separator characters other than space.

Long-running: START answers `accepted` and completes when the session ends
(server deadline 5 hours). Server: `wire/catalogue.ts`; migration
`1736073000000-AgentAssistCommands` widens `agent_command` and
`response_action` type CHECKs listing every type.

## 3. Capability `assist:request` (server)

Request, view and end a remote-assistance session. Held by
`ENDPOINT_SECURITY` and `IT_OPERATIONS`. The optional second approval uses
the existing `response:approve`.

## 4. Policy section `assist` (strict: unknown keys refused)

`enabled`, `relays[]` (`id`, `address`, `server_name`, `certificate_pem`),
`max_fps`, `consent_timeout_seconds`, `max_session_minutes`. There is no key
for remote control.

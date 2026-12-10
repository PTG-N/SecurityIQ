# Proposal (control-plane lane): `path` pattern in the response action catalogue (SR-04)

Status: open. Raised by the control-plane lane, round 8 (10 Dec 2026).

**Core triage (round 7, 10 Dec 2026):** not core-owned and NOT APPLIED:
`modules/response` belongs to no lane, so the architect must assign it
(STATUS.md "Decisions still needed"). Nothing reaches an agent today: the
agent and `AgentCommandService.issue` both refuse these paths. When it is
done, use the round 7 rules (`\??` and `\GLOBAL??` in any slash mix).

## Finding

`services/security-api/src/modules/response/action-catalogue.ts` validates
the `path` parameter type (used by `QUARANTINE_FILE.path`, an
`edr_delegate` entry) with:

```ts
path: /^(\/|[A-Za-z]:\\).+/,
```

It accepts `//attacker/share/x`, `/??/C:/x`, `/\attacker\share`, `C:\a\..\b`,
`C:\x:stream` and paths with CR/LF, so `ResponseService` will record and the
decision gates will evaluate a QUARANTINE_FILE whose path is a UNC path.

## What already stops it

No UNC, device or namespace path reaches an agent: the dispatcher's
`edr_delegate` branch issues through `AgentCommandService.issue`, which
validates with `wire/catalogue.ts` (`local_abs_path` = the TypeScript port
of `pathsafe.LocalAbs`, then `pathsafe.ForOS` for the device's platform)
before any approval is spent or anything is signed. The action is then
reported as approved but **not enforced**
(`agent-command.service.spec.ts`, "SR-04: never signs QUARANTINE_FILE ...").
Policy paths are checked the same way (`wire/policy-paths.ts`).

## Ask

The `PATTERNS` table and the `QUARANTINE_FILE` entry are outside the
control-plane lane (it owns only the four `agent_operation` entries), so
this lane did not change them. Whoever owns `modules/response` should make
the `path` type refuse at request time what the agent refuses, e.g.:

```ts
import { localAbs } from '../agent-control/wire/pathsafe';
// in validateAction, for p.type === 'path':
if (typeof value !== 'string' || localAbs(value)) errors.push(`Parameter '${p.name}' is not a valid local absolute path.`);
```

so an operator sees the refusal when proposing the action, not after
approving it.

## Review (control-plane round 9, 10 Dec 2026)

Still open and still accurate: `action-catalogue.ts` line 468 is unchanged
on `feature/endpoint-agent` 17e2340, and the agent-side refusal described
above still holds (spec "SR-04: never signs QUARANTINE_FILE ...").

Related change this round (SR-22): `AgentCommandService.issue` now signs with
the device's own key during a command-key rotation. A device that must
re-enrol (it never reported the rotated key) gets no command at all: the
issue is refused (`CommandRefusedError`), so the dispatcher reports the
approved action as **not enforced**, exactly like a refused path. Nothing
here changes the ask above.

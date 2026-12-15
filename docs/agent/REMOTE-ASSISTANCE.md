# Remote assistance: design (batch D2)

Lane: rassist · Status: design for `lane/rassist` · Decision 14 item 4 ·
15 Dec 2026

This replaces the **Remote Control** function of **ManageEngine Endpoint
Central** on Quest Global's internal, managed devices with the agent module
**`assist`**, a small relay inside the access gateway (`accessgw`), the
control-plane routes under `/api/v1/assist` and the console **Remote
Assistance** page.

**What is built in this batch: view-only screen sharing.** A technician sees
the user's screen after the user accepted, for a bounded time, and nothing
else. **Remote control (keyboard and mouse) is designed in section 9 and not
built.** Remote shell, remote command, remote script and remote file
browsing are **out of scope entirely** (CLAUDE.md rule 1) and are not
designed.

Everything runs in **user mode** (rule 5), standard-library Go only, built
with `CGO_ENABLED=0`.

## 1. What this does NOT do compared with the incumbent

| Incumbent has | SecurityIQ batch D2 | Consequence |
| --- | --- | --- |
| Remote control: keyboard and mouse | **Not built.** Designed (section 9) behind an architect decision that does not exist | The technician talks the user through the fix (phone or Teams) while watching |
| Remote shell, command prompt, script, registry and file browser, file transfer | **Out of scope** (rule 1: no generic execution) | Use the approved agent operations (queries, artefacts, software, patches, configuration baseline) |
| Unattended access (no user present) | **Refused by design** | A device with nobody logged on cannot be viewed |
| Silent or "notify only" mode | **Refused by design**: every session needs the logged-in user's explicit accept | A user who does not answer within the consent timeout declines |
| macOS and Linux desktops | **Windows only.** macOS: documented gap (section 8.2). Linux desktops: documented gap (section 8.3); servers are out of scope | macOS and Linux users get help by a meeting tool's screen sharing until a follow-up batch |
| Video-grade frame rate, audio, chat, clipboard, multi-monitor selection | Periodic PNG tiles of the changed parts of the whole virtual desktop at **1–5 frames per second** (default 2), no audio, no chat, no clipboard | Good enough to read an error dialog and follow a user's clicks; not for video |
| Session recording | **Not built** (off by default in the design, section 6) | Nothing of the screen is stored anywhere after the session |

## 2. Session flow

```
technician (assist:request)          control plane                 relay (accessgw)            device: agent (service) + helper (user)
  │ request: device, reason, ticket ──►│ assist_session awaiting_approval or issued
  │                                    │ (optional) second person with response:approve approves
  │                                    │ START_ASSIST_SESSION signed, single use, 10 min to deliver,
  │                                    │   bound to device, technician, relay, session id, endsAt
  │                                    │──── command over the agent session (mTLS, pinned CA) ──────►│ verify (signature, device, expiry, replay)
  │                                    │ signed relay document every 5 s ──►│ knows: session, device,   │ helper started in the active user's session
  │                                    │                                    │ cert hashes, ends_at,     │ CONSENT PROMPT: technician, reason, ticket
  │                                    │                                    │ viewer token hash         │   Yes / No, default No, timeout = No
  │                                    │                                    │                           │ accept → indicator (always on top, Stop)
  │                                    │                                    │◄── outbound HTTP/2 stream, TLS 1.3, device cert, pinned relay cert
  │ viewer page polls frames ─────────►│── viewer token, pinned relay cert ─►│ tiles of the latest frame │ capture (GDI), changed tiles, PNG
  │                                    │                                    │                           │
  │ End ──────────────────────────────►│ END_ASSIST_SESSION ────────────────────────────────────────────►│ end
  │                                    │ server timeout at ends_at: END + relay drops the session        │ agent ends at endsAt by its own clock
```

1. A technician holding the new capability **`assist:request`** requests a
   session for one device, with a reason (required) and a ticket (optional),
   and a duration (1 minute to the tenant's maximum, default 30, at most
   240).
2. If the tenant setting **`require_second_approver`** is on, the session
   waits for a **different person** holding `response:approve` (separation
   of duties, enforced by a database CHECK as well as in code). Otherwise it
   is issued at once.
3. The control plane issues **`START_ASSIST_SESSION`**: signed by the
   device's command key, bound to the device (`device_id`), the technician
   (`technician`), the relay (`relayId`), the session (`sessionId`) and the
   hard end (`endsAt`); the command itself must reach the device within its
   lifetime (10 minutes) and is executed at most once (the agent's durable
   replay check; the module also refuses a `sessionId` it has seen; the
   relay accepts one device stream per session, once).
4. The agent starts its own signed binary in **helper mode** in the active
   user's session. The helper shows the **consent prompt** naming the
   technician, the reason and the ticket, with **No** as the default button.
   No answer within `consent_timeout_seconds` (default 60) is No. Nothing is
   captured before Yes: the capture code is not called until the answer is
   Yes (unit-tested and proven in the local pilot).
5. After Yes the helper shows an **always-on-top indicator** ("Your screen
   is being shared with … — Stop sharing") and starts capturing; the agent
   opens one outbound HTTP/2 stream to the relay and forwards the frames.
6. The session ends at the first of: the user presses **Stop** (or closes
   the indicator, or logs off), `END_ASSIST_SESSION`, `endsAt` (agent clock),
   the relay closing the stream (the control plane's timeout removes it from
   the relay document; a stale document drops every session), the `assist`
   policy being turned off, the agent stopping.

There are **no inbound ports on the device**: the device dials the relay,
the relay never dials the device.

## 3. Threat model

Assets: what is on the user's screen (mail, chat, HR and customer data,
credentials typed in clear on screen), the user's privacy, and the trust
that the indicator is honest.

| Threat | Control |
| --- | --- |
| A technician views a screen without the user knowing | Consent prompt on the device, default No, timeout No; the indicator is visible for the whole session and only the helper (in the user's session) can show frames; the agent refuses a session when no user is logged on |
| A forged or modified START (attacker on the network, compromised proxy) | Ed25519 / P-256 command signature over every parameter (technician, reason, relay, session, endsAt); device binding; 10 minute delivery window; durable replay check |
| A replayed START (the same signed bytes delivered again) | Agent: replay store by command id (rejected, "already executed") and a used-session store; relay: one stream per session, never reopened. Proven in the local pilot |
| Frames sent somewhere else (DNS spoofing, a rogue relay) | The relay's address and **certificate** come only from signed policy; TLS 1.3, ALPN h2, the pinned certificate is the only root (`module.GatewayDialer`); no system roots; no proxy |
| A rogue device injecting frames into another device's session | The relay requires the tenant device CA client certificate, its CN must equal the session's `device_id` and its SHA-256 must be one of the device's active certificates in the signed relay document |
| Someone other than the requesting technician watching | The control plane serves frames only to the technician who requested the session (`assist:request`), and audits the first view by each user; the relay serves frames only with the per-session viewer token (32 random bytes; the relay knows only its SHA-256) |
| A session that never ends | Three independent clocks: the agent's `endsAt`, the relay document's `ends_at`, the control plane's timeout sweep (END command + removal from the relay document); the relay document itself expires after 2 minutes, so a relay cut off from the control plane drops every session |
| Spoofed prompt text ("IT says click Yes") | The technician name is the authenticated user's e-mail, not free text; reason and ticket are length-limited, printable, no control or bidirectional-override characters (`display_text` kind); the prompt always says which organisation's tool is asking and that No is safe |
| Session used as remote code execution | View only: the agent has no input-injection, clipboard, file or command path at all (rule 1). The command catalogue gains no parameter that can carry a command |
| CPU or bandwidth abuse | `max_fps` 1–5, only changed 128×128 tiles are sent, `Budget().Allow()` checked before every frame, at most one session per device, 8 MiB per message, per-session byte cap at the relay |
| The user's privacy beyond the session | No recording (section 6); the relay keeps only the latest tile per grid cell in memory and drops it when the session ends; the control plane stores no frame |

### 3.1 What an attacker with a stolen technician account can and cannot do

**Can:**

- Request a session for any device in the tenant, with a plausible reason,
  and watch the screen **if the logged-in user clicks Yes**. Social
  engineering of the user ("this is IT, please accept") is the realistic
  attack. Mitigations: the tenant can require a second approver
  (`require_second_approver`), every request, approval, consent, view and
  end is in the audit chain with the technician's identity, the prompt
  names the technician's e-mail, and the user can stop at any time.
- See whatever the user shows during the session, until the user presses
  Stop, the technician ends it, or it reaches its duration (maximum 4 hours,
  tenant default 60 minutes).

**Cannot:**

- See a screen without the user accepting it on the device, see a device
  with nobody logged on, or hide the indicator (the helper shows it before
  the first capture; the agent ends the session if the helper exits).
- Type, click, run anything, read or write files, or copy the clipboard:
  none of that exists in the agent.
- Approve their own request when the second approver is required (database
  CHECK `approved_by <> technician_id`), or watch another technician's
  session (the frames route checks the requester).
- Point the device at their own server: the relay comes from signed policy
  and its certificate is pinned.
- Re-use an old START or session: single use on the agent and on the relay.
- Extend a session: `endsAt` is signed and the agent enforces it by its own
  clock.

## 4. Consent

- Shown by the helper in the **active console session** (Windows:
  `WTSGetActiveConsoleSessionId`; if the console is at the logon screen, the
  first active Remote Desktop session). No logged-on user → the session ends
  with `no_user` and nothing is captured. Unattended sessions are not
  possible.
- Text: "SecurityIQ remote assistance (Quest Global IT). <technician e-mail>
  asks to VIEW your screen. Reason: … Ticket: … The technician can see your
  screen but cannot control it. You can stop sharing at any time. Allow?"
  Buttons Yes / No, **No is the default**; the window is top-most and
  system-modal.
- Timeout `consent_timeout_seconds` (default 60, 15–300) → declined
  (`timeout`).
- The answer goes in the `assist_session_consent` event (`outcome`
  `accepted` | `declined` | `timeout` | `no_user` | `error`) and the audit
  chain.
- Recording, if a later batch adds it, must be disclosed in this prompt
  ("This session is recorded and kept for N days") before it may be enabled.

## 5. Audit

Every step is an entry in the existing hash-chained audit log
(`AuditService.append`), target `assist_session/<id>`:

| Action | When | Payload |
| --- | --- | --- |
| `assist.session_requested` | technician requests | device, reason, ticket, minutes, relay, approval required |
| `assist.session_approved` / `assist.session_rejected` | second person decides | approver, note |
| `agent.command_issued` | START / END signed and queued | the full signed parameters |
| `assist.session_consent` | the device reports the answer | outcome, at |
| `assist.session_started` | the stream starts | at |
| `assist.session_viewed` | the first frame request by each user | viewer |
| `assist.session_end_requested` | technician ends | command id |
| `assist.session_ended` | the device or the server timeout ends it | end reason, duration, frames, bytes, relay-observed frames |
| `assist.settings_saved`, `assist.relay_saved`, `assist.section_published` | configuration | the values |

The device side reports `assist_session_consent`, `assist_session_start` and
`assist_session_end` events (schema 2.7.0) with `command_id` = the START
command, so the same facts are also in the security event store, from the
device's own view. The relay reports what it saw (frames, bytes, stream
start and end) with every poll, so a device that lies about having ended is
contradicted by the relay.

## 6. Retention and recording

- **Frames:** in memory only, on the relay (latest tile per 128×128 cell of
  the current session) and in the console tab while it is open. Nothing is
  written to disk on the device, the relay or the control plane. The relay
  drops a session's tiles when it ends.
- **Viewer token:** kept in the `assist_session` row while the session is
  open and set to NULL when it ends; the relay knows only its SHA-256.
- **Metadata** (who, when, device, consent, duration, end reason): kept with
  the audit chain (tenant retention, append-only).
- **Recording:** not built. Design for a later batch: a policy option
  `recording` (default off) in the `assist` section; when on, the relay
  writes the tile stream encrypted with a per-session data key wrapped by
  the tenant key, retention at most 30 days with deletion by a sweep, and
  the consent prompt says so (section 4). A recording without the prompt's
  disclosure would be refused by the agent.

## 7. Privacy

- View only, whole desktop: the user should close what they do not want to
  show before pressing Yes; the prompt says the technician sees the screen.
- The indicator is excluded from capture where Windows supports it
  (`WDA_EXCLUDEFROMCAPTURE`, Windows 10 2004+) so it does not hide content
  in the viewer; it is always visible to the user.
- The Windows secure desktop (UAC prompts, the lock screen, Ctrl+Alt+Del) is
  not captured: GDI cannot read it from the user's session. A technician
  sees a black or stale frame there.
- No keystrokes, clipboard, audio or files are collected.
- Events carry the technician's e-mail, the reason and the ticket; they are
  operational records of the IT function, kept like the rest of the audit.

## 8. Per operating system

### 8.1 Windows (built)

The agent runs as a service in session 0, which has no access to the user's
desktop. On START the module:

1. finds the target session (`WTSGetActiveConsoleSessionId`, or the first
   active session from `WTSEnumerateSessionsW`);
2. gets the user's token (`WTSQueryUserToken`; needs the service's
   `SeTcbPrivilege`, which LocalSystem holds), makes a primary token
   (`DuplicateTokenEx`) and its environment (`CreateEnvironmentBlock`);
3. starts **its own executable** (`os.Executable`, the signed agent binary)
   as `securityiq-agent assist-helper` with `CreateProcessAsUserW` on
   `winsta0\default`, with two anonymous pipes as stdin and stdout. No
   other binary is ever started and no argument comes from the server.

The helper (`internal/modules/assist/helper`):

- shows the consent prompt (`MessageBoxTimeoutW`, falling back to
  `MessageBoxW` with the service enforcing the timeout);
- after Yes, creates the indicator window (`WS_EX_TOPMOST`, a Stop button,
  re-asserted top-most every second, `SetWindowDisplayAffinity`
  `WDA_EXCLUDEFROMCAPTURE` where available);
- captures the virtual screen with GDI (`GetDC`, `CreateCompatibleDC`,
  `CreateDIBSection`, `BitBlt` with `CAPTUREBLT`) after
  `SetProcessDPIAware`, compares 128×128 tiles with the previous frame,
  and PNG-encodes (standard library) only the changed tiles;
- writes the tiles to the service over the pipe in the same framed format
  the relay accepts (`internal/assistwire`); the service checks every
  message's size and shape before forwarding;
- exits when its stdin closes; the service kills it 5 s later if it has not.

DXGI desktop duplication is faster but needs COM vtable calls on D3D11
devices; GDI is enough at 1–5 frames per second and is kept for simplicity.

What has run: unit tests on Linux (module, relay, wire), and on the GitHub
Windows runner the real GDI capture, the real indicator window with a
simulated Stop click, and the consent prompt's timeout path
(`TestWindowsDesktop*`, `agent.yml`). **Not run:** the helper started by a
LocalSystem service into a real user's session (`CreateProcessAsUserW`)
— that needs a Windows VM with the agent installed as a service and a user
logged on; it is the first item of the VM run.

### 8.2 macOS (gap)

Screen capture from a LaunchDaemon needs the **Screen Recording** (TCC)
permission, which an MDM profile cannot grant (only "allow standard users
to approve"), and a GUI prompt from a daemon needs a per-user LaunchAgent
or `osascript` (a script interpreter; refused by rule 1). The system
`screencapture` binary run from the root daemon captures only the desktop
background without the permission, and in the user's GUI session it would
still need TCC approval for the agent. Doing this properly needs a signed
user-session LaunchAgent with ScreenCaptureKit (cgo / Swift), which this
batch does not build. **`assist` reports `unsupported` on macOS.**

### 8.3 Linux desktops (gap)

X11 capture without libraries is possible (`GetImage` over the X socket),
but the consent prompt and the indicator need a toolkit or a raw X11 window
implementation, Wayland needs the xdg-desktop-portal ScreenCast (D-Bus +
PipeWire), and the agent's systemd service is not in the user's session.
Not cheap: **`assist` reports `unsupported` on Linux.** Servers have no
desktop and are out of scope. The local pilot runs the module on Linux only
with the `assistfixture` build tag (a fake desktop), which release builds
cannot select.

## 9. Remote control (designed, NOT built)

Keyboard and mouse injection lets the technician type any command into a
shell the user has open: it is generic execution by another route (rule 1).
It is therefore **not built**: building even a disabled injection path ships
an input-injection primitive in every agent binary, which a single later
change could expose. The design below is what a later batch would build
**only after** the architect records a written decision in
`docs/agent/decisions/` — no such decision exists, and this lane did not
write one.

Required, all of them:

1. **A written architect decision** naming remote control, the tenants and
   device groups it may be used for, and the review it went through.
2. **A build-time capability.** Input injection is compiled only into a
   separately built and separately signed agent flavour (`-tags
   assistcontrol`), never into the standard agent; the standard agent's
   command parser refuses a control request. A test asserts the standard
   build has no reference to `SendInput`.
3. **Not turnable on by policy alone.** The `assist` policy section has no
   key for it (unknown keys are refused). The capability is requested per
   session by a separate parameter of START (`mode: control`) that only the
   control flavour accepts, and the control plane issues it only when the
   tenant's decision record is present and a second person approved this
   session.
4. **Per-session end-user consent for control, separately from viewing**,
   with its own prompt ("… asks to CONTROL your mouse and keyboard"),
   default No, and a hot-key (Ctrl+Alt+Pause in the helper) and the Stop
   button that both revoke control at once while viewing continues.
5. **Bounded input:** the helper injects only mouse moves, clicks and
   key events (`SendInput`) into the user's own session; no clipboard, no
   Ctrl+Alt+Del (the secure desktop cannot receive injected input), rate
   limited, every input event counted in the end-of-session event.
6. **Audit:** control grants and revocations as their own audit actions,
   and recording on by default for control sessions (with disclosure).

## 10. Contracts

See `docs/agent/proposals/rassist-contracts.md`. In short: event types
`assist_session_consent`, `assist_session_start`, `assist_session_end`
(schema 2.7.0); commands `START_ASSIST_SESSION` (proto 27) and
`END_ASSIST_SESSION` (proto 28) with the parameter kinds `principal` and
`display_text`; the server capability `assist:request`; the strict policy
section `assist`.

## 11. Server

- Tables (`1736074000000-AssistSessions`, forced RLS): `assist_session`,
  `assist_relay` (which access gateways act as relays and where the control
  plane reaches their viewer listener), `assist_setting` (per tenant:
  second approver, maximum minutes).
- Routes: operator side `/api/v1/assist/*`; relay side
  `POST /api/v1/agent-control/assist-relay/session` (agent-authenticated:
  the relay is an enrolled gateway device), which returns the signed relay
  document and takes the relay's per-session counters. Its signing domain
  `securityiq-assist-relay-v1` is on the server's closed list of domains the
  command key may sign (`wire/canonical.ts` `SIGNING_DOMAINS`).
- A sweep every 15 s reconciles sessions from the device's events and the
  command results, issues END at `ends_at`, marks sessions whose START was
  never answered as failed, and clears viewer tokens of ended sessions.

## 12. Local pilot proof

`deploy/local-pilot/ci/assist-e2e.mjs`, with the agent built with the
`assistfixture` tag (a fake frame source and a fake consent answer read from
`SIQ_ASSIST_DIR`): no frames before consent; declined consent yields
nothing; accepted consent streams frames to the viewer through the relay;
Stop and expiry both end the session; END from the console ends it; the
same signed START delivered again is rejected as a replay.

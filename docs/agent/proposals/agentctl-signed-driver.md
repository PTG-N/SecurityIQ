# Proposal (lane agentctl): a signed Windows kernel driver for tamper resistance

**For:** the architect. **Status:** proposal only. Nothing is built.
CLAUDE.md rule 5 forbids a kernel driver without written approval in
`docs/agent/decisions/`; this file asks for that decision and makes the case.

## Problem

`AGENT-CONTROL-GUARDRAILS.md` part A makes the agent hard to stop by
accident and noisy to stop on purpose, entirely in user mode: a restrictive
service DACL, recovery actions, a watchdog service, locked-down folder
ACLs, uninstall tokens, tamper events and server-side silence alerts.

What user mode cannot do on Windows:

1. **Stop an administrator.** An administrator can take ownership of the
   service object or its registry key, rewrite the DACL, and stop or delete
   both services. `SeDebugPrivilege` lets them open and terminate the
   process. We only see it afterwards (`agent_killed`, silence alert).
2. **Protect the process from injection or memory tampering.** Without
   Protected Process Light (PPL) any administrator can inject a thread or
   patch memory; we cannot even detect that cheaply.
3. **Protect files.** An administrator can always change the ACL of
   `C:\Program Files\SecurityIQ` and replace the binary; we detect the hash
   change at the next start.
4. **Block, rather than react.** Process-creation blocking today kills a
   process after it started (respond's blocklist).

The incumbents we replace (CrowdStrike Falcon, Defender for Endpoint) all
use a kernel component for these.

## Options

| Option | What it gives | What it costs |
| --- | --- | --- |
| A. Stay user mode (today) | Detection and reporting, slow-down for casual tampering | Admins can stop the agent; documented honestly in the console |
| B. Minifilter + object callbacks driver | `ObRegisterCallbacks` strips `PROCESS_TERMINATE`/`PROCESS_VM_WRITE` from handles to the agent and watchdog; a file-system minifilter denies writes to the install and state folders and the service registry keys (`CmRegisterCallbackEx`) except from the agent itself; `PsSetCreateProcessNotifyRoutineEx` can deny a process creation (true prevention) | Microsoft attestation signing (Partner Center, EV certificate, HLK or attestation-only for Windows 10+ client), a kernel C codebase outside our Go-only rule, a bug can blue-screen every Quest Global laptop, driver update path, HVCI compatibility testing |
| C. ELAM driver + PPL service | The agent service runs as `PROTECTED_PROCESS_LIGHT` (Antimalware signer): non-protected processes, even SYSTEM, cannot terminate, inject into or debug it; the service cannot be stopped by an admin | Requires membership of the Microsoft Virus Initiative (MVI) and an ELAM driver with the anti-malware certificate resources; the agent binary and every DLL it loads must be signed with that certificate; strict rules on what a PPL process may load |

## Recommendation

1. **Now:** option A (built). It is enough to detect and alert on tamper,
   which is the requirement the console can honestly meet today.
2. **Next (decision needed):** start the MVI application for option C. It
   is the smallest kernel footprint (the ELAM driver does almost nothing at
   run time) and the largest gain (an admin cannot stop or inject into the
   agent). Lead time is months; nothing else depends on it.
3. **Only if prevention-before-execution becomes a requirement:** option
   B, as a separate, minimal C driver with its own lane, code review by
   someone with Windows kernel experience, HLK testing, and a staged ring
   rollout (B.1 of the guardrails design) with an automatic rollback.

## Decisions requested

- D1. Approve applying for MVI membership and an ELAM/PPL design (option C).
- D2. Whether kernel-mode code (option B) is in scope at all for 2027.
- D3. Who owns Microsoft Partner Center, the EV certificate and attestation
  signing if either is approved.

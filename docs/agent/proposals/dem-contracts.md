# Proposal: digital experience monitoring contracts (batch D1, decision 14 item 4)

Design and data inventory: `docs/agent/EXPERIENCE.md`. Applied in this lane
as separate commits, each with its proto change, docs and tests, following
batches Z, F1, F2 and F3.

1. **Event types** `experience_sample` (one device-health and network
   aggregate per report interval) and `experience_probe` (one round of
   synthetic probes to the policy-listed targets). No payload object is
   required: the aggregates are in `raw_event` (EXPERIENCE.md sections
   1.2 to 1.5). Both essential (never shed; low volume: one of each per
   5 minutes by default). Event schema 2.7.0 (2.6.0 was the host
   firewall, batch F2). The proto `Event.event_type` comment names them;
   server `wire/events.ts` mirrors them and routes them to the experience
   rollup tables instead of `security_event`.
2. **Policy section** `experience` (strict: unknown keys refused),
   documented in `CONTRACTS.md`; server `POLICY_SECTIONS` gains
   `experience`.

**No command.** The module is read-only. A "probe now" command
(`RUN_EXPERIENCE_PROBE_NOW`) was considered and not added: the module runs
a probe round at once whenever its section's targets change, the minimum
probe interval is one minute, and a command would add a proto value, a
server catalogue entry, a constraint migration and an issuing route for no
capability that a republished section does not already give.

No runtime capability is added: the probes reach the access gateway through
the access module's loopback HTTP proxy (`access_proxy`), not through a
cross-module import.

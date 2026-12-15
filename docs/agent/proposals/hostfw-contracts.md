# Proposal: host firewall contracts (batch F2, decision 14 item 4)

Design: `docs/agent/HOST-FIREWALL.md`. Applied in this lane as separate
commits, each with its proto change, docs and tests, following batch Z.

1. **Event types** `firewall_block` (requires `network`; `response_status`
   `blocked` or `detected` in audit mode; `rule.rule_id`) and
   `firewall_status` (state changes of the managed rule set, `raw_event`
   as in HOST-FIREWALL.md section 7). Both essential (never shed). Event
   schema 2.6.0 (2.5.0 was configuration enforcement, batch F3). Server `wire/events.ts` mirrors them.
2. **Commands** `APPLY_FIREWALL_POLICY` (parameter `policySha256`, kind
   `sha256`, required: the hash of the exact `firewall` section bytes the
   command may enforce) and `REMOVE_FIREWALL_POLICY` (no parameters). Owner
   module `firewall`, no decision-gate approval at the agent (the control
   plane requires a second person for rollouts to more than one device and
   refuses both types on the generic command route). Proto values 25 and
   26. The `agent_command` type CHECK is widened by a migration that adds
   the two values to the constraint's current list, so lanes adding
   commands in parallel (devctl, cfgenf) do not drop each other's values.
3. **Policy section** `firewall` (strict: unknown keys refused), documented
   in `CONTRACTS.md`; server `POLICY_SECTIONS` gains `firewall`.

No runtime capability is added.

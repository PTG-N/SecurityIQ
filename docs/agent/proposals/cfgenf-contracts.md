# cfgenf lane: contract changes for configuration enforcement (batch F3)

Decision 14 authorises this batch to apply its own contract changes, each in
its own commit with the proto change, docs and tests. Design:
`docs/agent/CONFIG-ENFORCEMENT.md`.

1. **Event types `config_change` and `config_drift`** (schema 2.5.0, after device control's 2.4.0). Both
   require `rule.rule_id`, the posture check the remediation fixes. Both are
   essential (never shed). `raw_event` carries `remediation_id`, `mode`,
   `outcome` and `post_check`, and for drift also `reapplied` and `reason`.
2. **Commands `APPLY_CONFIG_BASELINE` (proto 23) and `REVERT_CONFIG` (proto
   24)**, owned by module `config`, with the new parameter kind
   `config_items`. Neither needs approval in the Go catalogue. High-impact
   items need an approval reference, checked by the module (agent) and by
   `AgentCommandService.issue` (server).
3. **Module `config`** and policy section `config` (unknown keys ignored).

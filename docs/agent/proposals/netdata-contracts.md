# Proposal: netdata lane contracts (decision 15)

Lane `netdata` (perimeter and data protection, `docs/agent/scope/netdata.md`).
Applied in separate commits on `lane/netdata`; numbers taken after
`lane/rassist` (event schema 2.8.0, commands 27 and 28; detect holds 29, itops 30, vulnmgmt 31).

1. **Event type `dlp_match`** (schema 2.10.0). Requires `file.file_path`.
   Essential (never shed). Counts and detector ids only; no content, no
   matched value, no snippet.
2. **Commands `APPLY_DLP_POLICY` (32) and `REMOVE_DLP_POLICY` (33)**, owned
   by `dlp`. `APPLY_DLP_POLICY` names the SHA-256 of the exact `dlp`
   section to enforce (`policySha256`, as `APPLY_DEVICE_CONTROL` and
   `APPLY_FIREWALL_POLICY`). Without it the module only audits, whatever the
   section says (rule 7). No approval at the agent; the control plane issues
   them only from the DLP enforcement rollout, which needs a second person
   for more than one device. Both are refused on the generic command route.
3. **Policy sections `netdetect` and `dlp`** (unknown keys refused), and the
   two module names. `netdetect` only observes events and emits
   `detection`; it handles no command and never changes the device.

The module table and the command-support row in CONTRACTS.md, and the
`commandSupport` entries in `cmd/agent/contracts_test.go`, land with item 2;
`TestCommandSupportByOS` passes once the `dlp` module is registered (next
commits on the lane).

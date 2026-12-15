# Host firewall management: design (batch F2)

Decision 14, item 4: replace CrowdStrike Falcon Firewall Management and the
ManageEngine firewall policy for Quest Global internal devices. The
SecurityIQ agent gets a `firewall` module that enforces a managed rule set
in user mode, and the control plane gets a policy editor, a two-person
rollout and per-device status. This document was written before the code;
section 11 lists what is not built or not yet run on a real machine.

## 1. What this does and does not do

| Incumbent function | SecurityIQ | Gap |
| --- | --- | --- |
| Central host-firewall policy (rules, groups, default inbound action) | `firewall` policy section, editor in the console | No per-user rules; no FQDN rules (addresses only) |
| Enforcement on Windows | WFP filters in SecurityIQ's own provider and sublayer | Application **publisher** rules are not enforced (path only) |
| Enforcement on Linux | nftables table `inet securityiq_firewall` | No application rules (nftables cannot match an executable path) |
| Enforcement on macOS | pf anchor `com.apple/010.com.securityiq.firewall` | No application rules (pf cannot match an executable path) |
| Monitor (audit) mode | `mode: audit` | Linux: real would-block packets; Windows and macOS: simulated from telemetry connection events |
| Blocked-connection events | `firewall_block` | Linux only in this batch (NFLOG); Windows WFP net events and macOS pflog are not built |
| Firewall status and tamper | `firewall_status` events, health detail | Windows: filter existence only, not foreign filters added to our sublayer |
| Location awareness | `profiles` (domain, private, public) | Windows only; see 4.3 for the other OSes |

The host's own firewall (Windows Defender Firewall, other nftables tables,
`/etc/pf.conf`) is never read, changed or removed. Managed rules are added
next to it, in objects SecurityIQ owns.

## 2. Policy section `firewall`

One signed policy document carries every section; this module reads
`firewall`. Unknown keys are **refused** (strict schema): a firewall rule
the agent silently ignores is worse than a refused policy. Nothing in the
section is executed (rule 1): it is data compiled into nftables syntax, pf
syntax or WFP structures by code, from validated values only.

```json
{
  "enabled": true,
  "mode": "enforce",
  "default_inbound": "block",
  "rollback_window": "5m",
  "unreachable_grace": "90s",
  "log_blocked": true,
  "log_rate_per_second": 5,
  "groups": [
    {"id": "smb-admin-only", "name": "Block inbound SMB from non-admin subnets", "rules": [
      {"id": "smb-admins", "direction": "inbound", "action": "allow", "protocol": "tcp",
       "local_ports": ["445"], "remote_addresses": ["10.20.0.0/24"]},
      {"id": "smb-others", "direction": "inbound", "action": "block", "protocol": "tcp", "local_ports": ["445"]}
    ]},
    {"id": "rdp-jump-only", "name": "Block RDP except jump hosts", "rules": [
      {"id": "rdp-jump", "direction": "inbound", "action": "allow", "protocol": "tcp",
       "local_ports": ["3389"], "remote_addresses": ["10.30.1.10", "10.30.1.11"]},
      {"id": "rdp-others", "direction": "inbound", "action": "block", "protocol": "tcp", "local_ports": ["3389"]}
    ]}
  ],
  "rules": [
    {"id": "no-telnet-out", "name": "No outbound telnet", "direction": "outbound", "action": "block",
     "protocol": "tcp", "remote_ports": ["23"]}
  ]
}
```

Evaluation order is **first match wins**: the rules of each group in group
order, then the top-level `rules`. A packet no rule matches gets
`default_inbound` (inbound) or is allowed (outbound). The full key table
with limits is in `CONTRACTS.md` "### `firewall`".

Limits: 64 groups, 512 rules in total, 32 port entries and 256 address
entries per rule, ids `[a-z0-9][a-z0-9._-]{0,63}` unique across the
document, names up to 128 printable characters, application paths absolute
and local (`pathsafe.LocalAbs`, 1024 characters), publishers up to 256
printable characters.

The **policy hash** is the lowercase hex SHA-256 of the section's exact
bytes as signed (the agent receives them verbatim). The server computes it
from the text it stores; the command carries it (section 3).

## 3. How policy reaches enforcement (rule 7)

Rule 7 forbids changing the device outside a verified command handler. A
new policy alone changes nothing on the device:

1. **Policy delivery.** `ApplyPolicy` parses and validates the section and
   keeps it as the *candidate* (with its hash). An invalid section is
   refused as a whole (`PolicyAck.module_errors`), and the previous
   candidate stays. The firewall in force is untouched.
2. **`APPLY_FIREWALL_POLICY {policySha256}`** (signed, device-bound,
   15-minute lifetime, owned by `firewall`). The handler applies the
   candidate **only if its hash equals `policySha256`**, so a command can
   never enforce a document the server did not mean. If the candidate is
   older (the policy and the command crossed), the command answers
   `accepted` and waits up to 5 minutes for the matching policy, then
   completes (`CompleteCommand`, decision 3). A candidate refused by
   `ApplyPolicy` with that hash fails at once with the refusal reason.
3. **`REMOVE_FIREWALL_POLICY`** (no parameters) removes everything the
   module applied and forgets the applied record.
4. **Re-apply at start.** The applied record (`applied.json` under the
   module StateDir: section bytes, hash, command id, time) is what a
   verified command applied. At start the module re-applies it, exactly as
   respond re-applies a commanded isolation: nftables and pf rules do not
   survive a reboot. It never applies the candidate at start.
5. **Automatic rollback** (section 6) is part of the `APPLY` command's
   contract: the command authorises "apply, and revert unless the control
   plane stays reachable". The revert restores the previous applied record
   (or removes the rule set when there was none).

Neither command needs a decision-gate approval at the agent (like
`APPLY_DNS_FILTER`): the control plane enforces a two-person approval for
any rollout that reaches more than one device (section 8), and refuses the
generic per-device command route for both types.

## 4. Enforcement per OS (user mode)

### 4.1 Common compilation

The policy compiles into an ordered list of *effective rules*. In front of
the managed rules, every OS gets the same fixed **core permits**, which no
policy can remove:

- loopback, both directions;
- **the control plane**: outbound TCP to each address the agent resolved
  for its server URL (`module.ControlPlaneEndpoints`), on that port, and its
  replies;
- replies to connections the device opened (and to inbound connections a
  rule allowed): stateful, as every host firewall;
- DHCPv4/DHCPv6 client traffic and ICMPv6 neighbour discovery.

Then the managed rules in order, then the default inbound action.

### 4.2 Precedence over isolation

Isolation (respond) always wins and is never weakened:

- **Linux**: isolation is the table `inet securityiq_isolation` (base chains
  at priority -10, policy drop). The firewall table uses its own base chains
  at priority -5. In nftables a packet must be accepted by *every* base
  chain on its hook; an `accept` in the firewall table cannot override a
  drop in the isolation table, and the firewall table never drops what
  isolation permits on the control-plane path (core permit above).
- **macOS**: the isolation anchor `com.apple/000.com.securityiq.isolation`
  sorts before the firewall anchor `com.apple/010.com.securityiq.firewall`
  and every isolation rule is `quick`, so while isolated pf decides every
  packet in the isolation anchor and the firewall anchor is never reached.
- **Windows**: isolation filters are in sublayer weight `0xFFFF`; the
  firewall sublayer has weight `0x8000`. WFP evaluates every sublayer and a
  block in any sublayer wins over a soft permit, and no firewall permit
  sets the hard-permit flag, so firewall permits cannot open a hole in
  isolation. Firewall *blocks* can still apply on top of isolation's permits;
  the firewall sublayer's top-weight control-plane permit keeps the agent's
  path open.

What we accept: on Windows and Linux a managed block rule can additionally
restrict traffic that isolation allows (an incident responder host in
`respond.allow_hosts`). That narrows, never widens, isolation; the control
plane is always kept open.

### 4.3 Profiles

`profiles` (`domain`, `private`, `public`; default all three) map to the
WFP condition `FWPM_CONDITION_CURRENT_PROFILE_ID` (the network category of
the interface: public 0, private 1, domain-authenticated 2). Linux and macOS
have no network profiles. There, fail closed: a **block** rule limited to
some profiles applies on every network, and an **allow** rule limited to
some profiles is skipped (status lists it). Rules naming all three profiles
apply as written.

### 4.4 Windows: WFP

- Own provider `{5E1A3C2B-7D4F-4B8E-9A61-0C2D3E4F5A71}` and sublayer
  `{5E1A3C2B-7D4F-4B8E-9A61-0C2D3E4F5A72}` (weight `0x8000`), distinct from
  isolation's. Persistent objects, so the rule set survives an agent stop
  and a reboot (tamper: stopping the service does not remove the firewall).
- Filters at the four ALE authorisation layers (connect and
  receive/accept, IPv4 and IPv6). Exact `FWP_UINT64` weights keep the policy
  order: core permits at the top, managed rule *i* of *n* at `2^32 + (n-i)`,
  the default inbound block at 1.
- Conditions: remote address (`FWP_V4/V6_ADDR_MASK`), ports
  (`FWP_UINT16` or `FWP_RANGE` of two), protocol, `ALE_APP_ID` from
  `FwpmGetAppIdFromFileName0` for `application.path` (a rule whose
  executable does not exist on the device is skipped and reported),
  `CURRENT_PROFILE_ID` for profiles. Conditions on the same field are
  ORed, on different fields ANDed; a rule with several address entries and
  several port entries is one filter.
- Apply is one WFP transaction: delete the recorded filter keys, add the new
  filters, commit; any error aborts and nothing changes. Remove deletes
  exactly the recorded keys, then the sublayer and provider (ignored while
  in use).
- Audit mode adds no filter (WFP has no log-only action without a callout
  driver); would-be blocks are simulated (section 7).
- Rule 5: no callout driver, no kernel component; `fwpuclnt.dll` from
  System32 by absolute path, standard-library syscalls only.

### 4.5 Linux: nftables

- One table, `inet securityiq_firewall`, with base chains `input` and
  `output` (priority -5, **policy accept**: the table's verdicts are the
  explicit rules). The `forward` hook is not managed (host firewall only).
- The script is `table …; delete table …; table … { … }`, loaded with
  `nft -f` from the module StateDir after `nft -c -f` validated it: one
  kernel transaction, so the old rule set is replaced atomically or not at
  all. `nft` comes from fixed paths only (never PATH).
- Each block rule is two rules: a rate-limited `log group 7713 prefix
  "siqfw:<mode>:<rule id>"` and the `drop` (a `limit` that does not match
  ends a rule, so it must not share one with the drop). Audit mode emits only
  the log rule. Rules use `ct state new` so established flows follow the
  stateful core permit.
- No application rules: nftables has no executable-path match (cgroup or
  uid matches are not the same thing). Such rules are skipped and reported.

### 4.6 macOS: pf

- Anchor `com.apple/010.com.securityiq.firewall`, evaluated by the stock
  `anchor "com.apple/*"` (checked before loading, as isolation does; refused
  otherwise). `/etc/pf.conf` is never edited.
- Enforce mode: every rule `quick`, in policy order, `keep state` on passes
  and `block drop log` for blocks. Audit mode: no block; rules in reverse
  order without `quick` (pf's last match is then the first policy match),
  would-be blocks as `pass log`.
- Load with `pfctl -a <anchor> -f <file>` after `pfctl -n -a <anchor> -f
  <file>` validated it (the anchor's rules are replaced in one load). pf is
  enabled with a reference token (`pfctl -E`), released with `pfctl -X
  <token>` on remove, so pf stays enabled if anything else enabled it.
- Known pf limit: a `pass quick` in our anchor ends evaluation, so Apple's
  later child anchors and rules after `com.apple/*` in `/etc/pf.conf` do not
  see traffic a managed **allow** rule matched. Stock macOS has nothing
  there; we document it rather than edit `pf.conf`.

## 5. Validation before apply

At `ApplyPolicy` (schema) and again in the command handler (schema plus the
device's facts), the policy is refused, with the reason, when:

- any key is unknown, any value out of range, any id duplicated;
- **a rule would block the control-plane connection**: an enabled
  `outbound` `block` rule whose protocol is `any` or `tcp`, whose remote
  ports include the control-plane port (or are empty), whose remote
  addresses contain a control-plane address (or are empty) and whose
  application condition could match the agent (none, or the agent's own
  path). The error names the rule and the endpoint, for example `rule
  "block-mgmt" would block the control-plane connection to
  10.200.1.1:8443; refused`. The core permit would keep the path open
  anyway; refusing makes the operator's intent and the result agree;
- the control-plane endpoints cannot be resolved (fail closed: the module
  cannot prove the connection is protected);
- the compiled rule set exceeds the OS limit (2048 WFP filters, 4096 nft
  rules) or the OS validator (`nft -c`, `pfctl -n`) refuses it.

## 6. Safe rollout: automatic rollback

After every successful apply the module enters a **guard window** of
`rollback_window` (default 5 minutes, 1–60 minutes). Every 10 seconds it
opens a TCP connection to the control-plane endpoints (the same addresses
and port the transport uses, through the firewall just applied) and closes
it. It rolls back when:

- the control plane has been unreachable for `unreachable_grace` (default
  90 s, 30 s – 10 min, less than the window) at any point in the window; or
- no probe succeeded at all by the end of the window.

Rollback re-applies the previous applied record (or removes the rule set),
emits `firewall_status` with `state: rolled_back`, the reason and the hash
it reverted, and reports health `degraded` until the next apply. The
`APPLY` command itself already answered `succeeded` (the change was made);
the server shows the rollback from the status event. A probe failure
outside the guard window never changes anything.

The probe is a TCP handshake, not a TLS session: it proves the firewall lets
the agent's connection through, which is what a firewall change can break.

## 7. Visibility

- **Health detail** (every heartbeat): `enforce sha256:<12 hex> rules 14
  (2 skipped) default_inbound block; guard 3m left`, or `audit …`,
  `not applied`, `drift: table removed`, `rolled back: …`.
- **`firewall_status`** (new event type, essential): on every apply,
  remove, rollback, drift and refusal, and once an hour while applied.
  `response_status` `allowed`; `raw_event`: `state` (`applied`, `removed`,
  `rolled_back`, `drift`, `refused`, `failed`), `policy_sha256`, `mode`,
  `method` (`wfp`, `nft`, `pf`), `rules_total`, `rules_applied`,
  `rules_skipped` (ids with reasons), `default_inbound`, `command_id`,
  `reason`, `drift` (what changed), `guard_until`.
- **`firewall_block`** (new event type, essential, requires `network`): one
  per blocked or would-be-blocked connection, `response_status` `blocked`
  (enforce) or `detected` (audit), `rule.rule_id` the matching rule (or
  `default_inbound`), `raw_event.mode`, `raw_event.source` (`nflog` or
  `simulated`). Deduplicated per rule, direction, remote address and local
  port for 60 s, and capped at `log_rate_per_second` (kernel limit on Linux
  as well).
  - Linux: NFLOG group 7713 over a `NETLINK_NETFILTER` socket (standard
    library syscalls), copying 128 bytes of each logged packet; the kernel
    rate limit keeps the cost bounded.
  - Windows and macOS: in audit mode the module observes telemetry's
    `network_connect` events (`module.EventObserver`) and evaluates them
    against the policy. Enforced blocks are not reported on these OSes in
    this batch (WFP net events need `FwpmNetEventSubscribe0` and the
    engine's net-event collection, a machine-wide setting; macOS needs a
    BPF reader on `pflog0`).
- **Drift** (every 60 s while applied, budget-gated): Linux lists the table
  as JSON and compares its fingerprint (rules without handles and counters)
  with the one taken right after apply; macOS does the same with `pfctl -a
  <anchor> -s rules` and checks pf is enabled; Windows checks every recorded
  filter key still exists. A change emits `firewall_status` `state: drift`
  (severity high) once per distinct drift and sets health `degraded`. The
  module **does not repair** drift by itself (rule 7); the console offers
  re-apply, which issues `APPLY_FIREWALL_POLICY` again.

## 8. Control plane

- **Policies** (`firewall_policy`, forced RLS): key, name, the section JSON,
  version. Saved with `config:write`, validated with the same rules as the
  agent (schema, limits, no `/0`, ports, ids), audited
  (`firewall.policy_saved`).
- **Rollouts** (`firewall_rollout`, forced RLS): apply a saved policy (or
  remove) for a device group or the tenant default. The request records the
  exact section text and its SHA-256 and the number of target devices.
  - One device: issued at once by the requester (`config:write`).
  - More than one device: `pending_approval`; a **different person** with
    `response:approve` approves it. The database enforces it too:
    `CHECK (approved_by <> requested_by)` and `CHECK (status <> 'dispatched'
    OR target_devices <= 1 OR approved_by IS NOT NULL)`. This is the same
    separation-of-duties approval network scan jobs use. The eight
    incident-response decision gates (`evaluateDecisionGates`) are **not**
    run: their evidence and fleet blast-radius gates are built for
    containment actions and would refuse every configuration rollout.
  - On approval the server publishes the next agent policy version for the
    group with the `firewall` section (other sections kept), then issues
    `APPLY_FIREWALL_POLICY {policySha256}` to each active device of the
    group, with the rollout id as `approval_ref` (traceability; the agent
    does not need it). Devices that were offline are re-issued by
    `POST firewall/rollouts/:id/dispatch` (and the console's re-apply).
- **Status per device**: the latest `firewall_status` per device (state,
  hash, mode, rules, drift, rollback) next to the hash the device's
  current rollout expects; **blocked connections**: recent
  `firewall_block` events.
- Commands `APPLY_FIREWALL_POLICY` and `REMOVE_FIREWALL_POLICY` are refused
  on the generic `devices/:id/commands` route: only rollouts issue them.

## 9. Console

Host Firewall page (`/firewall`): policies (rule groups and rules, edit
as JSON with a rule table preview), rollouts (request, approve or reject,
status, re-dispatch), per-device status (applied hash vs expected, mode,
drift, rollbacks) and recent blocked connections.

## 10. Contract changes

Each lands in its own commit with its proto change, docs and tests
(proposal: `docs/agent/proposals/hostfw-contracts.md`):

1. Event types `firewall_block` (requires `network`) and `firewall_status`;
   event schema 2.6.0. Server `wire/events.ts`.
2. Commands `APPLY_FIREWALL_POLICY {policySha256: sha256}` and
   `REMOVE_FIREWALL_POLICY`, owner `firewall`, no approval at the agent;
   proto values 25 and 26; Go and server catalogues; the `agent_command`
   type CHECK widened by a migration that adds the two values to whatever
   the constraint holds when it runs, listing every known type (device
   control's and config's included; it runs after their migrations).
3. Policy section `firewall` in `CONTRACTS.md` and the server's section
   list.

No new runtime capability: the module uses `ControlPlaneEndpoints`,
`IsolationView` (status only) and `EventObserver`.

## 11. Limits and what was not run

- Linux enforcement, rollback and control-plane protection are proven in the
  local-pilot CI against the real agent in a network namespace. No run on a
  real Windows or macOS machine: the WFP and pf code is unit-tested against
  fake engines and generated-rule golden checks, and cross-compiled.
- Windows: no blocked-connection events for enforced blocks; publisher
  rules not enforced; foreign filters added to our sublayer are not
  detected as drift.
- Linux and macOS: no application rules; profiles per 4.3.
- No FQDN rules: addresses must be given as IPs or CIDR blocks.
- Existing connections: Linux and macOS keep established flows across a
  policy change (stateful core permit); WFP re-authorises flows, so on
  Windows a newly blocked flow is cut.

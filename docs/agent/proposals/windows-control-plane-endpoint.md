# Proposal: control-plane endpoints for the isolation agent permit (windows lane, round 5)

**Status:** APPLIED by core round 8 (11 Dec 2026): `module.ControlPlaneEndpoints`, `agentrt.ControlPlaneResolver`, wired from `server_url`; `moduletest.Runtime.ControlPlane`. Originally PROPOSED (10 Dec 2026), for the core lane. **Blocking:**
`cmd/agent` `TestPolicyKeysDocumented` fails on `lane/windows-r5` until the
two SR2-04 rows below are added to CONTRACTS.md (the windows lane does not
edit CONTRACTS.md). Fixes the root cause of
security review 2 finding SR2-03. Nothing in this proposal is applied by the
windows lane: the respond module already uses the capability when a Runtime
offers it, and is safe (no agent permit at all) while none does.

## Why

While a Windows device is isolated, the WFP "agent permit" lets the agent
reach its control plane even if the control plane's address changes. Before
round 5 that permit was `ALE_APP_ID == agent exe AND TCP`: any process
started from the agent's image (by any user, then injected into) could reach
**any** address (SR2-03, High).

Round 5 limits the permit (`respond/wfp_plan.go`) to:

```
ALE_APP_ID  == the agent executable
ALE_USER_ID == O:SYG:SYD:(A;;CC;;;SY)        (LocalSystem: the agent service)
remote addr == one control-plane address     (one filter per address)
remote port == the server URL's port
protocol    == TCP, outbound only
```

A standard user who runs the exe has a user token, so the `ALE_USER_ID`
condition does not match and the process gets no permit. A copy started by
an administrator as SYSTEM still matches, but such an attacker can delete
the filters anyway.

The respond module has no way to learn the control plane's address:
`module.Runtime` gives no handle on the agent's configuration, and modules
must not import `internal/config` or `internal/agent`. So the permit needs a
Runtime accessor.

## Proposed contract change (core lane)

An optional Runtime capability, type-asserted like `module.ArtefactUploads`
(new file `internal/module/controlplane.go`):

```go
package module

// ControlPlaneEndpoints is an optional Runtime capability: the addresses
// and port the agent's transport uses for its configured server URL.
//
// The host is the server URL's host; the port is the URL's port (443 when
// absent). Addresses are what the agent itself last resolved for that host
// (the transport's own lookup, or the IP literal of the URL), never an
// address the server sent. A host that cannot be resolved returns an error,
// never an empty "any" answer. Proxied deployments return the proxy's
// address and port (the proxy is what the agent connects to).
type ControlPlaneEndpoints interface {
	ControlPlaneEndpoints(ctx context.Context) ([]netip.AddrPort, error)
}
```

Implementation notes for `agentrt`:

- Parse `config.ServerURL` once; take host and port (`443` for `https`
  without a port).
- An IP-literal host returns that address. A name is resolved with the same
  resolver the transport dials with; cache the result for up to 5 minutes
  and refresh on the transport's reconnect, so a refresh while isolated sees
  what the transport actually dialled.
- With an HTTPS proxy configured (`HTTPS_PROXY`), return the proxy's
  endpoint instead.
- `moduletest.Runtime` gains an optional `ControlPlane []netip.AddrPort`
  field implementing it, so every lane can test against it.

## What the respond module does with it (already implemented)

`respond/endpoints.go`:

- Only when `respond.isolation.allow_agent` is true. The result of
  `ISOLATE_ENDPOINT` and the `response_action` event carry
  `agent_permit`: `off`, `unavailable` (no capability, lookup failed, or
  an endpoint that is unspecified, multicast or has port 0, which refuses
  the whole list) or `control_plane`.
- At `ISOLATE_ENDPOINT`, at the start-up re-apply, and every 5 minutes while
  isolated, it asks for the endpoints. When they changed, it re-applies the
  recorded isolation (same allow list and options); WFP replaces the old
  filters in one transaction. A failed lookup keeps the last applied
  permit. Each refresh emits a `response_action` with
  `trigger = isolation_refresh` and the new `agent_endpoints`.
- The WFP isolation record (`isolation-wfp.json`) records
  `agent_endpoints`.

## Policy default

Until a Runtime implements the capability, `respond.isolation.allow_agent`
defaults to **false** (round 5), so only `allow_hosts` are reachable. The
control plane must be listed in `allow_hosts` (which also covers a fixed
address). With the capability merged, the default can stay false; turning it
on is safe.

## CONTRACTS.md (`respond` section), requested change

Replace the `isolation.allow_agent` row with:

| Key | Default | Rule |
| --- | --- | --- |
| `isolation.allow_agent` | `false` | WFP only. While isolated, outbound TCP from the agent's executable running as SYSTEM to the control plane's current addresses on its port (from the Runtime's `ControlPlaneEndpoints`, refreshed every 5 min). No capability: no permit |

and in the paragraph under the table: "allow_dns and allow_dhcp default to
true, allow_agent to false".

### Also requested (SR2-04, same round)

Add two rows to the `respond` section:

| Key | Default | Rule |
| --- | --- | --- |
| `isolation.allow_hosts_any_process` | `false` | `false`: allow hosts reachable by the agent only, outbound (WFP: agent image AND SYSTEM; Linux: agent uid). `true`: every process, both directions (VPN gateway, IR host that connects in) |
| `isolation.dns_dhcp_any_process` | `false` | `false`: DNS only from SYSTEM / NETWORK SERVICE (Windows) or root / systemd-resolve (Linux); Windows DHCP only from SYSTEM / LOCAL SERVICE / NETWORK SERVICE. `true`: every process |

and replace the sentence under the table with: "WFP honours all five
switches; the netsh fallback honours `allow_dns` and `allow_dhcp` only;
Linux honours all but `allow_agent`; macOS ignores them." The residual-risk
table is in `windows-respond-policy.md`.

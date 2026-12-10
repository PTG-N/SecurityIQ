package respond

// Windows Filtering Platform isolation: the filter PLAN.
//
// This file has no build tag on purpose. It decides which WFP filters make
// up an isolation (layers, conditions, weights, actions) as plain data, so
// the plan is unit-tested on every CI runner. wfp_firewall.go applies a plan
// through an abstract engine (also tested everywhere with a fake), and
// wfp_windows.go is the only code that turns it into fwpuclnt.dll calls.
//
// Design (see docs/agent/proposals/windows-respond-policy.md):
//
//   - One provider and one sublayer with fixed GUIDs, owned by SecurityIQ.
//     The sublayer has a high weight. WFP evaluates every sublayer and a
//     BLOCK in any sublayer beats a (soft) PERMIT in another, so the host's
//     own firewall allow rules can no longer open a hole — unlike the netsh
//     mechanism, where pre-existing outbound allow rules stayed effective.
//   - In that sublayer, at each of the four ALE authorisation layers
//     (connect and receive/accept, IPv4 and IPv6): one block-all filter at
//     the lowest weight, and permit filters at higher weights for loopback,
//     DHCP/DHCPv6, IPv6 neighbour discovery, DNS to the host's configured
//     resolvers only, and respond.allow_hosts.
//   - Every object is PERSISTENT (added outside a dynamic session with the
//     persistent flag): isolation survives an agent crash, a service stop
//     and a reboot. An isolated host must stay isolated; only
//     RELEASE_ISOLATION removes it, deleting exactly the recorded filter
//     keys.
//   - ALE filters authorise flows, and WFP re-authorises existing flows when
//     policy changes, so an already-open connection to a host outside the
//     allow list is cut too (no blanket "established" permit — the same
//     semantics as the Linux nftables table).

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/securityiq/agent/internal/sensors/etw/wfp"
)

// wfpGUID is a Windows GUID in its in-memory layout.
type wfpGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

func (g wfpGUID) String() string {
	return fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
		g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1],
		g.Data4[2], g.Data4[3], g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7])
}

// IsZero reports whether g is the nil GUID.
func (g wfpGUID) IsZero() bool { return g == wfpGUID{} }

// parseWFPGUID parses "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" (braces optional).
func parseWFPGUID(s string) (wfpGUID, error) {
	s = strings.TrimSuffix(strings.TrimPrefix(s, "{"), "}")
	p := strings.Split(s, "-")
	if len(p) != 5 || len(p[0]) != 8 || len(p[1]) != 4 || len(p[2]) != 4 || len(p[3]) != 4 || len(p[4]) != 12 {
		return wfpGUID{}, fmt.Errorf("bad GUID %q", s)
	}
	b, err := hex.DecodeString(p[3] + p[4])
	if err != nil {
		return wfpGUID{}, fmt.Errorf("bad GUID %q", s)
	}
	d1, e1 := strconv.ParseUint(p[0], 16, 32)
	d2, e2 := strconv.ParseUint(p[1], 16, 16)
	d3, e3 := strconv.ParseUint(p[2], 16, 16)
	if e1 != nil || e2 != nil || e3 != nil {
		return wfpGUID{}, fmt.Errorf("bad GUID %q", s)
	}
	g := wfpGUID{Data1: uint32(d1), Data2: uint16(d2), Data3: uint16(d3)}
	copy(g.Data4[:], b)
	return g, nil
}

func mustWFPGUID(s string) wfpGUID {
	g, err := parseWFPGUID(s)
	if err != nil {
		panic(err)
	}
	return g
}

// newWFPKey returns a random (version 4) GUID for one filter.
func newWFPKey() (wfpGUID, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return wfpGUID{}, err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	g := wfpGUID{Data1: binary.BigEndian.Uint32(b[0:]), Data2: binary.BigEndian.Uint16(b[4:]), Data3: binary.BigEndian.Uint16(b[6:])}
	copy(g.Data4[:], b[8:])
	return g, nil
}

// MarshalText / UnmarshalText let records store GUIDs as strings.
func (g wfpGUID) MarshalText() ([]byte, error) { return []byte(g.String()), nil }

func (g *wfpGUID) UnmarshalText(b []byte) error {
	v, err := parseWFPGUID(string(b))
	if err != nil {
		return err
	}
	*g = v
	return nil
}

// Fixed identities of the SecurityIQ provider and sublayer. Never change
// them: release and re-apply find the objects of older agents by them.
var (
	wfpProviderKey = mustWFPGUID("{5E1A3C2B-7D4F-4B8E-9A61-0C2D3E4F5A6B}")
	wfpSubLayerKey = mustWFPGUID("{5E1A3C2B-7D4F-4B8E-9A61-0C2D3E4F5A6C}")
)

const (
	wfpProviderName = "SecurityIQ Endpoint Agent"
	wfpSubLayerName = "SecurityIQ Isolation"
	// wfpSubLayerWeight is the highest sublayer weight: ours is evaluated
	// first. (Arbitration across sublayers is "block wins" regardless.)
	wfpSubLayerWeight = 0xFFFF
)

// ALE layer and condition field keys, from the OS-neutral wfp package
// (internal/sensors/etw/wfp), where their structures are layout-tested.
var (
	layerALEAuthConnectV4    = wfpGUID(wfp.LayerALEAuthConnectV4)
	layerALEAuthConnectV6    = wfpGUID(wfp.LayerALEAuthConnectV6)
	layerALEAuthRecvAcceptV4 = wfpGUID(wfp.LayerALEAuthRecvAcceptV4)
	layerALEAuthRecvAcceptV6 = wfpGUID(wfp.LayerALEAuthRecvAcceptV6)

	condIPRemoteAddress = wfpGUID(wfp.CondIPRemoteAddress)
	condIPRemotePort    = wfpGUID(wfp.CondIPRemotePort)
	condIPLocalPort     = wfpGUID(wfp.CondIPLocalPort)
	condIPProtocol      = wfpGUID(wfp.CondIPProtocol)
	condFlags           = wfpGUID(wfp.CondFlags)
	condALEAppID        = wfpGUID(wfp.CondALEAppID)
	condALEUserID       = wfpGUID(wfp.CondALEUserID)
)

// wfpLayer names the four ALE layers the plan uses.
type wfpLayer string

const (
	wfpConnectV4 wfpLayer = "ale_auth_connect_v4"
	wfpConnectV6 wfpLayer = "ale_auth_connect_v6"
	wfpRecvV4    wfpLayer = "ale_auth_recv_accept_v4"
	wfpRecvV6    wfpLayer = "ale_auth_recv_accept_v6"
)

var wfpLayers = []wfpLayer{wfpConnectV4, wfpRecvV4, wfpConnectV6, wfpRecvV6}

func (l wfpLayer) key() wfpGUID {
	switch l {
	case wfpConnectV4:
		return layerALEAuthConnectV4
	case wfpConnectV6:
		return layerALEAuthConnectV6
	case wfpRecvV4:
		return layerALEAuthRecvAcceptV4
	case wfpRecvV6:
		return layerALEAuthRecvAcceptV6
	}
	return wfpGUID{}
}

func (l wfpLayer) v6() bool { return l == wfpConnectV6 || l == wfpRecvV6 }

func (l wfpLayer) inbound() bool { return l == wfpRecvV4 || l == wfpRecvV6 }

// wfpField is a condition field; wfpMatch a match type (FWP_MATCH_TYPE).
type wfpField string

const (
	fieldRemoteAddr wfpField = "ip_remote_address"
	fieldRemotePort wfpField = "ip_remote_port"
	fieldLocalPort  wfpField = "ip_local_port"
	fieldProtocol   wfpField = "ip_protocol"
	fieldFlags      wfpField = "flags"
	fieldAppID      wfpField = "ale_app_id"
	fieldUserID     wfpField = "ale_user_id"
)

func (f wfpField) key() wfpGUID {
	switch f {
	case fieldRemoteAddr:
		return condIPRemoteAddress
	case fieldRemotePort:
		return condIPRemotePort
	case fieldLocalPort:
		return condIPLocalPort
	case fieldProtocol:
		return condIPProtocol
	case fieldFlags:
		return condFlags
	case fieldAppID:
		return condALEAppID
	case fieldUserID:
		return condALEUserID
	}
	return wfpGUID{}
}

type wfpMatch uint32

const (
	matchEqual       = wfpMatch(wfp.MatchEqual)
	matchFlagsAllSet = wfpMatch(wfp.MatchFlagsAllSet)
)

const condFlagIsLoopback = wfp.ConditionFlagIsLoopback

const (
	protoICMPv6 = 58
	protoTCP    = 6
	protoUDP    = 17
)

// wfpCondition is one filter condition. Exactly one value is set:
// Prefix (remote address; FWP_V4_ADDR_MASK / FWP_V6_ADDR_MASK), U8
// (protocol), U16 (port / ICMP type), U32 (flags), Blob (application id,
// FWP_BYTE_BLOB_TYPE) or SIDs (ALE user id: the engine builds the security
// descriptor O:SYG:SYD:(A;;CC;;;sid)... that matches only these accounts;
// wfp.MatchSecurityDescriptor).
//
// WFP semantics: conditions on DIFFERENT fields are ANDed; conditions on
// the SAME field are ORed. The plan relies on this for "UDP or TCP".
type wfpCondition struct {
	Field  wfpField     `json:"field"`
	Match  wfpMatch     `json:"match"`
	Prefix netip.Prefix `json:"prefix,omitempty"`
	U8     uint8        `json:"u8,omitempty"`
	U16    uint16       `json:"u16,omitempty"`
	U32    uint32       `json:"u32,omitempty"`
	Blob   []byte       `json:"blob,omitempty"`
	SIDs   []string     `json:"sids,omitempty"`
}

type wfpAction string

const (
	wfpPermit wfpAction = "permit"
	wfpBlock  wfpAction = "block"
)

// FWP_ACTION_BLOCK / FWP_ACTION_PERMIT (both terminating).
func (a wfpAction) code() uint32 {
	if a == wfpBlock {
		return wfp.ActionBlock
	}
	return wfp.ActionPermit
}

// Filter weights (FWP_UINT8 weight classes 0–15; higher is evaluated first
// inside the sublayer). Every permit outranks the block-all filter.
const (
	weightBlockAll  uint8 = 0
	weightAgent     uint8 = 11
	weightAllowHost uint8 = 12
	weightDNS       uint8 = 13
	weightInfra     uint8 = 14 // DHCP, DHCPv6, neighbour discovery
	weightLoopback  uint8 = 15
)

// wfpFilterSpec is one filter of the plan. Key is assigned when applied.
type wfpFilterSpec struct {
	Key        wfpGUID        `json:"key"`
	Name       string         `json:"name"`
	Layer      wfpLayer       `json:"layer"`
	Action     wfpAction      `json:"action"`
	Weight     uint8          `json:"weight"`
	Conditions []wfpCondition `json:"conditions,omitempty"`
}

// maxWFPFilters bounds a plan (64 allow hosts × several addresses each).
const maxWFPFilters = 1024

// wfpPlanInput is everything an isolation plan depends on.
type wfpPlanInput struct {
	// Allow: control plane and other SOC hosts, already resolved.
	Allow []netip.Prefix
	// Resolvers: the host's configured DNS servers.
	Resolvers []netip.Addr
	// AgentAppID: FwpmGetAppIdFromFileName0 of the agent executable; nil
	// when unknown (then no agent permit is added: stricter, never looser).
	AgentAppID []byte
	// AgentEndpoints: the control plane's current addresses and port, as
	// the agent resolved its configured server URL. The agent permit is
	// limited to exactly these; empty means no agent permit.
	AgentEndpoints []netip.AddrPort
	Opts           IsolationOptions
}

// maxAgentEndpoints bounds the agent permit (one filter per endpoint).
const maxAgentEndpoints = 32

// normaliseEndpoints validates, unmaps, de-duplicates and sorts endpoints.
// Anything that is not a concrete unicast address with a port is refused:
// the permit must never widen to "any address" or "any port".
func normaliseEndpoints(in []netip.AddrPort) ([]netip.AddrPort, error) {
	seen := map[netip.AddrPort]bool{}
	var out []netip.AddrPort
	for _, ep := range in {
		a := ep.Addr().Unmap().WithZone("")
		if !ep.IsValid() || ep.Port() == 0 || !a.IsValid() || a.IsUnspecified() || a.IsMulticast() {
			return nil, fmt.Errorf("refused: invalid control-plane endpoint %v", ep)
		}
		ep = netip.AddrPortFrom(a, ep.Port())
		if !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	if len(out) > maxAgentEndpoints {
		return nil, fmt.Errorf("refused: %d control-plane endpoints (limit %d)", len(out), maxAgentEndpoints)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out, nil
}

// buildWFPPlan returns the isolation filters. With no resolvers DNS is
// permitted to the allow hosts only — never to any address, which would
// leave a DNS tunnel open. Options switch off the DNS and DHCP permits and
// the agent's own outbound permit.
//
// The result is deterministic for the same inputs (sorted, deduplicated),
// so its signature tells whether an applied isolation is still current.
func buildWFPPlan(in wfpPlanInput) ([]wfpFilterSpec, error) {
	if len(in.Allow) == 0 {
		return nil, errors.New("refused: empty allow list")
	}
	allow4, allow6, err := splitPrefixes(in.Allow)
	if err != nil {
		return nil, err
	}
	var dns4, dns6 []netip.Addr
	if in.Opts.AllowDNS {
		dns4, dns6 = splitAddrs(in.Resolvers)
	}
	var appID []byte
	if in.AgentAppID != nil {
		if !wfp.ValidAppID(in.AgentAppID) {
			return nil, errors.New("refused: malformed agent application id")
		}
		appID = append([]byte(nil), in.AgentAppID...)
	}
	var endpoints []netip.AddrPort
	if in.Opts.AllowAgent && appID != nil && len(in.AgentEndpoints) > 0 {
		if endpoints, err = normaliseEndpoints(in.AgentEndpoints); err != nil {
			return nil, err
		}
	}
	// SR2-04: who may use each permit. Every condition below is ANDed.
	//   - DNS to the resolvers: the DNS client service (Dnscache runs as
	//     NETWORK SERVICE) and SYSTEM. A user process cannot open its own
	//     socket to port 53 (iodine-style raw DNS tunnels); it can still
	//     ask Dnscache to resolve a name, which is the residual channel
	//     documented in windows-respond-policy.md (allow_dns: false closes
	//     it).
	//   - DHCP: the DHCP client service (LOCAL SERVICE), plus NETWORK
	//     SERVICE and SYSTEM. Windows has no privileged ports, so without
	//     this any user able to bind UDP 68 had a UDP channel to any host.
	//   - Allow hosts: the agent only (its image AND SYSTEM; SYSTEM alone if
	//     the image id is unknown), outbound only. allow_hosts_any_process
	//     restores "every process, both directions" (VPN gateway, an IR
	//     jump host that connects in).
	var dnsUsers, dhcpUsers []string
	if !in.Opts.DNSDHCPAnyProcess {
		dnsUsers = []string{wfp.SIDLocalSystem, wfp.SIDNetworkService}
		dhcpUsers = []string{wfp.SIDLocalSystem, wfp.SIDLocalService, wfp.SIDNetworkService}
	}
	var plan []wfpFilterSpec
	add := func(name string, l wfpLayer, a wfpAction, w uint8, conds ...wfpCondition) {
		plan = append(plan, wfpFilterSpec{Name: name, Layer: l, Action: a, Weight: w, Conditions: conds})
	}
	u8 := func(f wfpField, v uint8) wfpCondition { return wfpCondition{Field: f, Match: matchEqual, U8: v} }
	u16 := func(f wfpField, v uint16) wfpCondition { return wfpCondition{Field: f, Match: matchEqual, U16: v} }
	addr := func(p netip.Prefix) wfpCondition {
		return wfpCondition{Field: fieldRemoteAddr, Match: matchEqual, Prefix: p}
	}
	userCond := func(sids ...string) wfpCondition {
		return wfpCondition{Field: fieldUserID, Match: matchEqual, SIDs: sids}
	}
	withUsers := func(users []string, conds ...wfpCondition) []wfpCondition {
		if len(users) > 0 {
			conds = append(conds, userCond(users...))
		}
		return conds
	}

	for _, l := range wfpLayers {
		dir := "out"
		if l.inbound() {
			dir = "in"
		}
		add("block all "+dir, l, wfpBlock, weightBlockAll)
		add("permit loopback "+dir, l, wfpPermit, weightLoopback,
			wfpCondition{Field: fieldFlags, Match: matchFlagsAllSet, U32: condFlagIsLoopback})
		hosts, dns := allow4, dns4
		if l.v6() {
			hosts, dns = allow6, dns6
		}
		// DHCP client traffic in both directions (offers/acks arrive as new
		// inbound flows to port 68 / 546).
		if l.v6() {
			if in.Opts.AllowDHCP {
				add("permit dhcpv6 "+dir, l, wfpPermit, weightInfra, withUsers(dhcpUsers,
					u8(fieldProtocol, protoUDP), u16(fieldLocalPort, 546), u16(fieldRemotePort, 547))...)
			}
			// Neighbour discovery: RS/NS/NA out, RA/NS/NA/redirect in.
			// ICMP type is carried in the local port field. Always on:
			// without it no IPv6 allow host is reachable at all.
			types := []uint16{133, 135, 136}
			if l.inbound() {
				types = []uint16{134, 135, 136, 137}
			}
			conds := []wfpCondition{u8(fieldProtocol, protoICMPv6)}
			for _, t := range types {
				conds = append(conds, u16(fieldLocalPort, t))
			}
			add("permit ndp "+dir, l, wfpPermit, weightInfra, conds...)
		} else if in.Opts.AllowDHCP {
			add("permit dhcp "+dir, l, wfpPermit, weightInfra, withUsers(dhcpUsers,
				u8(fieldProtocol, protoUDP), u16(fieldLocalPort, 68), u16(fieldRemotePort, 67))...)
		}
		if !l.inbound() {
			for _, r := range dns {
				add("permit dns "+r.String(), l, wfpPermit, weightDNS, withUsers(dnsUsers,
					addr(netip.PrefixFrom(r, r.BitLen())), u16(fieldRemotePort, 53),
					u8(fieldProtocol, protoUDP), u8(fieldProtocol, protoTCP))...)
			}
			// The agent permit (SR2-03): outbound TCP from the agent's
			// executable, running as SYSTEM, to the control plane's
			// current addresses on its port, and nothing else. The user
			// condition is what stops a standard user who starts (and
			// injects into) a copy of the agent exe: the app id alone
			// is only the image path. Outbound only: nothing connects in.
			for _, ep := range endpoints {
				if ep.Addr().Is6() != l.v6() {
					continue
				}
				a := ep.Addr()
				add("permit agent "+ep.String()+" "+dir, l, wfpPermit, weightAgent,
					wfpCondition{Field: fieldAppID, Match: matchEqual, Blob: appID},
					userCond(wfp.SIDLocalSystem),
					addr(netip.PrefixFrom(a, a.BitLen())), u16(fieldRemotePort, ep.Port()),
					u8(fieldProtocol, protoTCP))
			}
		}
		for _, p := range hosts {
			switch {
			case in.Opts.AllowHostsAnyProcess:
				add("permit host "+p.String()+" "+dir, l, wfpPermit, weightAllowHost, addr(p))
			case l.inbound():
				// Agent-only: replies to its outbound flows need no
				// inbound permit (ALE authorises the flow once).
			case appID != nil:
				add("permit host "+p.String()+" "+dir, l, wfpPermit, weightAllowHost, addr(p),
					wfpCondition{Field: fieldAppID, Match: matchEqual, Blob: appID}, userCond(wfp.SIDLocalSystem))
			default:
				add("permit host "+p.String()+" "+dir, l, wfpPermit, weightAllowHost, addr(p), userCond(wfp.SIDLocalSystem))
			}
		}
	}
	if len(plan) > maxWFPFilters {
		return nil, fmt.Errorf("refused: isolation needs %d filters (limit %d); shorten respond.allow_hosts", len(plan), maxWFPFilters)
	}
	return plan, nil
}

func splitPrefixes(in []netip.Prefix) (v4, v6 []netip.Prefix, err error) {
	seen := map[netip.Prefix]bool{}
	for _, p := range in {
		if !p.IsValid() {
			return nil, nil, fmt.Errorf("invalid allow prefix %v", p)
		}
		a := p.Addr().Unmap().WithZone("")
		bits := p.Bits()
		if p.Addr().Is4In6() {
			if bits < 96 {
				return nil, nil, fmt.Errorf("invalid allow prefix %v", p)
			}
			bits -= 96
		}
		q := netip.PrefixFrom(a, bits).Masked()
		if q.Bits() == 0 {
			return nil, nil, fmt.Errorf("refused: allow prefix %v would allow every address", p)
		}
		if seen[q] {
			continue
		}
		seen[q] = true
		if q.Addr().Is4() {
			v4 = append(v4, q)
		} else {
			v6 = append(v6, q)
		}
	}
	less := func(s []netip.Prefix) func(i, j int) bool {
		return func(i, j int) bool { return s[i].String() < s[j].String() }
	}
	sort.Slice(v4, less(v4))
	sort.Slice(v6, less(v6))
	return v4, v6, nil
}

func splitAddrs(in []netip.Addr) (v4, v6 []netip.Addr) {
	seen := map[netip.Addr]bool{}
	for _, a := range in {
		if !a.IsValid() || a.IsUnspecified() {
			continue
		}
		a = a.Unmap().WithZone("")
		if seen[a] {
			continue
		}
		seen[a] = true
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	sort.Slice(v4, func(i, j int) bool { return v4[i].Less(v4[j]) })
	sort.Slice(v6, func(i, j int) bool { return v6[i].Less(v6[j]) })
	return v4, v6
}

// planSignature identifies a plan's content, ignoring filter keys.
func planSignature(plan []wfpFilterSpec) string {
	stripped := make([]wfpFilterSpec, len(plan))
	for i, f := range plan {
		f.Key = wfpGUID{}
		stripped[i] = f
	}
	b, _ := json.Marshal(stripped)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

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

// ALE layer GUIDs (fwpmu.h).
var (
	layerALEAuthConnectV4    = mustWFPGUID("{C38D57D1-05A7-4C33-904F-7FBCEEE60E82}")
	layerALEAuthConnectV6    = mustWFPGUID("{4A72393B-319F-44BC-84C3-BA54DCB3B6B4}")
	layerALEAuthRecvAcceptV4 = mustWFPGUID("{E1CD9FE7-F4B5-4273-96C0-592E487B8650}")
	layerALEAuthRecvAcceptV6 = mustWFPGUID("{A3B42C97-9F04-4672-B87E-CEE9C483257F}")
)

// Condition field GUIDs (fwpmu.h). ICMP type/code share the local/remote
// port fields at the ALE layers (FWPM_CONDITION_ICMP_TYPE/CODE).
var (
	condIPRemoteAddress = mustWFPGUID("{B235AE9A-1D64-49B8-A44C-5FF3D9095045}")
	condIPRemotePort    = mustWFPGUID("{C35A604D-D22B-4E1A-91B4-68F674EE674B}")
	condIPLocalPort     = mustWFPGUID("{0C1BA1AF-5765-453F-AF22-A8F791AC775B}")
	condIPProtocol      = mustWFPGUID("{3971EF2B-623E-4F9A-8CB1-6E79B806B9A7}")
	condFlags           = mustWFPGUID("{632CE23B-5167-435C-86D7-E903684AA80C}")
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
	}
	return wfpGUID{}
}

type wfpMatch uint32

const (
	matchEqual       wfpMatch = 0 // FWP_MATCH_EQUAL
	matchFlagsAllSet wfpMatch = 6 // FWP_MATCH_FLAGS_ALL_SET
)

// FWP_CONDITION_FLAG_IS_LOOPBACK.
const condFlagIsLoopback = 0x00000001

const (
	protoICMPv6 = 58
	protoTCP    = 6
	protoUDP    = 17
)

// wfpCondition is one filter condition. Exactly one value is set:
// Prefix (remote address; FWP_V4_ADDR_MASK / FWP_V6_ADDR_MASK), U8
// (protocol), U16 (port / ICMP type) or U32 (flags).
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
}

type wfpAction string

const (
	wfpPermit wfpAction = "permit"
	wfpBlock  wfpAction = "block"
)

// FWP_ACTION_BLOCK / FWP_ACTION_PERMIT (both terminating).
func (a wfpAction) code() uint32 {
	if a == wfpBlock {
		return 0x1001
	}
	return 0x1002
}

// Filter weights (FWP_UINT8 weight classes 0–15; higher is evaluated first
// inside the sublayer). Every permit outranks the block-all filter.
const (
	weightBlockAll  uint8 = 0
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

// buildWFPPlan returns the isolation filters for allow (control plane and
// other SOC hosts, already resolved) and resolvers (the host's configured
// DNS servers). With no resolvers DNS is permitted to the allow hosts only
// — never to any address, which would leave a DNS tunnel open.
//
// The result is deterministic for the same inputs (sorted, deduplicated),
// so its signature tells whether an applied isolation is still current.
func buildWFPPlan(allow []netip.Prefix, resolvers []netip.Addr) ([]wfpFilterSpec, error) {
	if len(allow) == 0 {
		return nil, errors.New("refused: empty allow list")
	}
	allow4, allow6, err := splitPrefixes(allow)
	if err != nil {
		return nil, err
	}
	dns4, dns6 := splitAddrs(resolvers)
	var plan []wfpFilterSpec
	add := func(name string, l wfpLayer, a wfpAction, w uint8, conds ...wfpCondition) {
		plan = append(plan, wfpFilterSpec{Name: name, Layer: l, Action: a, Weight: w, Conditions: conds})
	}
	u8 := func(f wfpField, v uint8) wfpCondition { return wfpCondition{Field: f, Match: matchEqual, U8: v} }
	u16 := func(f wfpField, v uint16) wfpCondition { return wfpCondition{Field: f, Match: matchEqual, U16: v} }
	addr := func(p netip.Prefix) wfpCondition {
		return wfpCondition{Field: fieldRemoteAddr, Match: matchEqual, Prefix: p}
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
			add("permit dhcpv6 "+dir, l, wfpPermit, weightInfra,
				u8(fieldProtocol, protoUDP), u16(fieldLocalPort, 546), u16(fieldRemotePort, 547))
			// Neighbour discovery: RS/NS/NA out, RA/NS/NA/redirect in.
			// ICMP type is carried in the local port field.
			types := []uint16{133, 135, 136}
			if l.inbound() {
				types = []uint16{134, 135, 136, 137}
			}
			conds := []wfpCondition{u8(fieldProtocol, protoICMPv6)}
			for _, t := range types {
				conds = append(conds, u16(fieldLocalPort, t))
			}
			add("permit ndp "+dir, l, wfpPermit, weightInfra, conds...)
		} else {
			add("permit dhcp "+dir, l, wfpPermit, weightInfra,
				u8(fieldProtocol, protoUDP), u16(fieldLocalPort, 68), u16(fieldRemotePort, 67))
		}
		if !l.inbound() {
			for _, r := range dns {
				add("permit dns "+r.String(), l, wfpPermit, weightDNS,
					addr(netip.PrefixFrom(r, r.BitLen())), u16(fieldRemotePort, 53),
					u8(fieldProtocol, protoUDP), u8(fieldProtocol, protoTCP))
			}
		}
		for _, p := range hosts {
			add("permit host "+p.String()+" "+dir, l, wfpPermit, weightAllowHost, addr(p))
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

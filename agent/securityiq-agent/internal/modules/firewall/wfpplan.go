package firewall

// Windows Filtering Platform plan for the managed rule set (HOST-FIREWALL.md
// 4.4). No build tag: the plan and the transaction logic are unit-tested on
// every runner against a fake engine; wfp_windows.go is the only code that
// turns them into fwpuclnt.dll calls.

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/securityiq/agent/internal/sensors/etw/wfp"
)

// Fixed identities of the firewall provider and sublayer, distinct from
// respond's isolation objects. Never change them: remove and re-apply find
// older agents' objects by them.
var (
	fwProviderKey = wfp.MustGUID("{5E1A3C2B-7D4F-4B8E-9A61-0C2D3E4F5A71}")
	fwSubLayerKey = wfp.MustGUID("{5E1A3C2B-7D4F-4B8E-9A61-0C2D3E4F5A72}")
	// condCurrentProfileID is FWPM_CONDITION_CURRENT_PROFILE_ID: the network
	// category (NL_NETWORK_CATEGORY) of the interface the packet uses.
	condCurrentProfileID = wfp.MustGUID("{AB3033C9-C0E3-4759-937D-5758C65D4AE3}")
)

const (
	fwProviderName = "SecurityIQ Host Firewall"
	fwSubLayerName = "SecurityIQ Host Firewall"
	// fwSubLayerWeight is below isolation's 0xFFFF. Arbitration across
	// sublayers is "block wins" either way; no permit here is a hard permit.
	fwSubLayerWeight = 0x8000
	// maxWFPFilters bounds a plan.
	maxWFPFilters = 2048
	// FWP_MATCH_RANGE and FWP_RANGE_TYPE (fwptypes.h).
	matchRange    uint32 = 5
	dataRangeType uint32 = 0x102
	// NL_NETWORK_CATEGORY values.
	netCategoryPublic  = 0
	netCategoryPrivate = 1
	netCategoryDomain  = 2
)

// Filter weights (FWP_UINT64; higher is evaluated first in the sublayer).
const (
	weightCore    uint64 = 1 << 40
	weightRules   uint64 = 1 << 32
	weightDefault uint64 = 1
)

// fwLayer is one of the four ALE authorisation layers.
type fwLayer string

const (
	layerConnect4 fwLayer = "ale_auth_connect_v4"
	layerConnect6 fwLayer = "ale_auth_connect_v6"
	layerRecv4    fwLayer = "ale_auth_recv_accept_v4"
	layerRecv6    fwLayer = "ale_auth_recv_accept_v6"
)

func (l fwLayer) key() wfp.GUID {
	switch l {
	case layerConnect4:
		return wfp.LayerALEAuthConnectV4
	case layerConnect6:
		return wfp.LayerALEAuthConnectV6
	case layerRecv4:
		return wfp.LayerALEAuthRecvAcceptV4
	case layerRecv6:
		return wfp.LayerALEAuthRecvAcceptV6
	}
	return wfp.GUID{}
}

func (l fwLayer) v6() bool      { return l == layerConnect6 || l == layerRecv6 }
func (l fwLayer) inbound() bool { return l == layerRecv4 || l == layerRecv6 }

// fwField names a condition field.
type fwField string

const (
	fRemoteAddr fwField = "ip_remote_address"
	fRemotePort fwField = "ip_remote_port"
	fLocalPort  fwField = "ip_local_port"
	fProtocol   fwField = "ip_protocol"
	fFlags      fwField = "flags"
	fAppID      fwField = "ale_app_id"
	fProfile    fwField = "current_profile_id"
)

func (f fwField) key() wfp.GUID {
	switch f {
	case fRemoteAddr:
		return wfp.CondIPRemoteAddress
	case fRemotePort:
		return wfp.CondIPRemotePort
	case fLocalPort:
		return wfp.CondIPLocalPort
	case fProtocol:
		return wfp.CondIPProtocol
	case fFlags:
		return wfp.CondFlags
	case fAppID:
		return wfp.CondALEAppID
	case fProfile:
		return condCurrentProfileID
	}
	return wfp.GUID{}
}

// fwCond is one condition; exactly one value kind is set. Conditions on
// the same field are ORed by WFP, on different fields ANDed.
type fwCond struct {
	Field   fwField
	Match   uint32
	Prefix  netip.Prefix
	U8      uint8
	U16     uint16
	Lo, Hi  uint16 // port range (Match == matchRange)
	U32     uint32
	AppPath string // resolved to an application id by the engine
}

type fwAction string

const (
	actPermit fwAction = "permit"
	actBlock  fwAction = "block"
)

// fwFilter is one filter of the plan.
type fwFilter struct {
	Name   string
	RuleID string
	Layer  fwLayer
	Action fwAction
	Weight uint64
	Conds  []fwCond
}

const (
	ipProtoICMP   = 1
	ipProtoTCP    = 6
	ipProtoUDP    = 17
	ipProtoICMPv6 = 58
)

func portConds(f fwField, rs []portRange) []fwCond {
	var out []fwCond
	for _, r := range rs {
		if r.Lo == r.Hi {
			out = append(out, fwCond{Field: f, Match: wfp.MatchEqual, U16: r.Lo})
		} else {
			out = append(out, fwCond{Field: f, Match: matchRange, Lo: r.Lo, Hi: r.Hi})
		}
	}
	return out
}

// wfpPlan builds the filters. Audit mode has none (WFP has no log-only
// action without a callout driver): applying an audit policy removes
// enforcement and the module simulates would-be blocks.
func wfpPlan(p *policy, rules []cRule, cp []netip.AddrPort) ([]fwFilter, error) {
	if len(cp) == 0 {
		return nil, errors.New("refused: no control-plane endpoint to protect")
	}
	if p.Audit {
		return nil, nil
	}
	var plan []fwFilter
	add := func(f fwFilter) { plan = append(plan, f) }
	u8 := func(f fwField, v uint8) fwCond { return fwCond{Field: f, Match: wfp.MatchEqual, U8: v} }
	u16 := func(f fwField, v uint16) fwCond { return fwCond{Field: f, Match: wfp.MatchEqual, U16: v} }
	layers := []fwLayer{layerConnect4, layerRecv4, layerConnect6, layerRecv6}
	for _, l := range layers {
		dir := "out"
		if l.inbound() {
			dir = "in"
		}
		add(fwFilter{Name: "permit loopback " + dir, Layer: l, Action: actPermit, Weight: weightCore + 4,
			Conds: []fwCond{{Field: fFlags, Match: wfp.MatchFlagsAllSet, U32: wfp.ConditionFlagIsLoopback}}})
		if l.v6() {
			add(fwFilter{Name: "permit dhcpv6 " + dir, Layer: l, Action: actPermit, Weight: weightCore + 2,
				Conds: []fwCond{u8(fProtocol, ipProtoUDP), u16(fLocalPort, 546), u16(fRemotePort, 547)}})
			types := []uint16{133, 135, 136}
			if l.inbound() {
				types = []uint16{134, 135, 136, 137}
			}
			conds := []fwCond{u8(fProtocol, ipProtoICMPv6)}
			for _, t := range types {
				conds = append(conds, u16(fLocalPort, t))
			}
			add(fwFilter{Name: "permit ndp " + dir, Layer: l, Action: actPermit, Weight: weightCore + 2, Conds: conds})
		} else {
			add(fwFilter{Name: "permit dhcp " + dir, Layer: l, Action: actPermit, Weight: weightCore + 2,
				Conds: []fwCond{u8(fProtocol, ipProtoUDP), u16(fLocalPort, 68), u16(fRemotePort, 67)}})
		}
		if !l.inbound() {
			for _, ep := range cp {
				a := ep.Addr().Unmap()
				if a.Is6() != l.v6() {
					continue
				}
				add(fwFilter{Name: "permit control plane " + netip.AddrPortFrom(a, ep.Port()).String(), Layer: l, Action: actPermit,
					Weight: weightCore + 3, Conds: []fwCond{
						{Field: fRemoteAddr, Match: wfp.MatchEqual, Prefix: netip.PrefixFrom(a, a.BitLen())},
						u16(fRemotePort, ep.Port()), u8(fProtocol, ipProtoTCP)}})
			}
		}
	}
	n := uint64(len(rules))
	for i, r := range rules {
		w := weightRules + (n - uint64(i))
		act := actBlock
		if r.Allow {
			act = actPermit
		}
		for _, l := range layers {
			if l.inbound() != r.Inbound {
				continue
			}
			if r.Proto == protoICMP && l.v6() || r.Proto == protoICMPv6 && !l.v6() {
				continue
			}
			var conds []fwCond
			if len(r.Addrs) > 0 {
				for _, a := range r.Addrs {
					if a.Addr().Is6() == l.v6() {
						conds = append(conds, fwCond{Field: fRemoteAddr, Match: wfp.MatchEqual, Prefix: a})
					}
				}
				if len(conds) == 0 {
					continue // no address of this family: the rule cannot match here
				}
			}
			switch r.Proto {
			case protoTCP:
				conds = append(conds, u8(fProtocol, ipProtoTCP))
			case protoUDP:
				conds = append(conds, u8(fProtocol, ipProtoUDP))
			case protoICMP:
				conds = append(conds, u8(fProtocol, ipProtoICMP))
			case protoICMPv6:
				conds = append(conds, u8(fProtocol, ipProtoICMPv6))
			}
			conds = append(conds, portConds(fRemotePort, r.Remote)...)
			conds = append(conds, portConds(fLocalPort, r.Local)...)
			if r.AppPath != "" {
				conds = append(conds, fwCond{Field: fAppID, Match: wfp.MatchEqual, AppPath: r.AppPath})
			}
			if r.Profiles != profAll {
				for _, pc := range []struct {
					bit uint8
					cat uint32
				}{{profPublic, netCategoryPublic}, {profPrivate, netCategoryPrivate}, {profDomain, netCategoryDomain}} {
					if r.Profiles&pc.bit != 0 {
						conds = append(conds, fwCond{Field: fProfile, Match: wfp.MatchEqual, U32: pc.cat})
					}
				}
			}
			add(fwFilter{Name: fmt.Sprintf("%s rule %s", act, r.ID), RuleID: r.ID, Layer: l, Action: act, Weight: w, Conds: conds})
		}
	}
	if p.DefaultBlock {
		for _, l := range []fwLayer{layerRecv4, layerRecv6} {
			add(fwFilter{Name: "block default inbound", RuleID: defaultInboundID, Layer: l, Action: actBlock, Weight: weightDefault})
		}
	}
	if len(plan) > maxWFPFilters {
		return nil, fmt.Errorf("refused: the rule set needs %d WFP filters (limit %d)", len(plan), maxWFPFilters)
	}
	return plan, nil
}

// wfpEngine is the fwpuclnt.dll surface the apply logic needs.
type wfpEngine interface {
	Begin() error
	Commit() error
	Abort() error
	Close() error
	EnsureProviderAndSubLayer() error
	// AddFilter adds f under key; appIDs maps application paths to ids.
	AddFilter(key wfp.GUID, f fwFilter, appIDs map[string][]byte) error
	// DeleteFilter deletes one filter; a missing filter is errWFPNotFound.
	DeleteFilter(key wfp.GUID) error
	FilterExists(key wfp.GUID) (bool, error)
	RemoveProviderAndSubLayer() error
	// AppID returns FwpmGetAppIdFromFileName0 for an existing executable.
	AppID(path string) ([]byte, error)
}

var errWFPNotFound = errors.New("wfp object not found")

func newFilterKey() (wfp.GUID, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return wfp.GUID{}, err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	g := wfp.GUID{Data1: binary.BigEndian.Uint32(b[0:]), Data2: binary.BigEndian.Uint16(b[4:]), Data3: binary.BigEndian.Uint16(b[6:])}
	copy(g.Data4[:], b[8:])
	return g, nil
}

// wfpApply replaces the filters with keys old by plan in ONE transaction.
// Rules whose executable is missing are left out (and returned as skipped)
// before the transaction starts. On any error the transaction is aborted
// and the previous filters stay in force.
func wfpApply(eng wfpEngine, plan []fwFilter, old []wfp.GUID) (keys []wfp.GUID, skip []skipped, err error) {
	appIDs := map[string][]byte{}
	missing := map[string]string{}
	for _, f := range plan {
		for _, c := range f.Conds {
			if c.Field != fAppID || c.AppPath == "" {
				continue
			}
			if _, done := appIDs[c.AppPath]; done {
				continue
			}
			if _, bad := missing[f.RuleID]; bad {
				continue
			}
			id, e := eng.AppID(c.AppPath)
			if e != nil || !wfp.ValidAppID(id) {
				missing[f.RuleID] = fmt.Sprintf("application %s not found on this device", c.AppPath)
				continue
			}
			appIDs[c.AppPath] = id
		}
	}
	seen := map[string]bool{}
	for _, f := range plan {
		if reason, bad := missing[f.RuleID]; bad && !seen[f.RuleID] {
			seen[f.RuleID] = true
			skip = append(skip, skipped{f.RuleID, reason})
		}
	}
	if err := eng.Begin(); err != nil {
		return nil, nil, err
	}
	abort := func(e error) ([]wfp.GUID, []skipped, error) {
		_ = eng.Abort()
		return nil, nil, e
	}
	if err := eng.EnsureProviderAndSubLayer(); err != nil {
		return abort(err)
	}
	for _, k := range old {
		if err := eng.DeleteFilter(k); err != nil && !errors.Is(err, errWFPNotFound) {
			return abort(fmt.Errorf("delete filter %s: %w", k, err))
		}
	}
	for _, f := range plan {
		if _, bad := missing[f.RuleID]; bad {
			continue
		}
		k, err := newFilterKey()
		if err != nil {
			return abort(err)
		}
		if err := eng.AddFilter(k, f, appIDs); err != nil {
			return abort(fmt.Errorf("add filter %q: %w", f.Name, err))
		}
		keys = append(keys, k)
	}
	if err := eng.Commit(); err != nil {
		return abort(err)
	}
	return keys, skip, nil
}

// wfpRemove deletes exactly the recorded filters in one transaction, then
// the sublayer and provider (ignored while something else uses them).
func wfpRemove(eng wfpEngine, old []wfp.GUID) error {
	if err := eng.Begin(); err != nil {
		return err
	}
	for _, k := range old {
		if err := eng.DeleteFilter(k); err != nil && !errors.Is(err, errWFPNotFound) {
			_ = eng.Abort()
			return fmt.Errorf("delete filter %s: %w", k, err)
		}
	}
	if err := eng.Commit(); err != nil {
		_ = eng.Abort()
		return err
	}
	return eng.RemoveProviderAndSubLayer()
}

// wfpDrift reports recorded filters that no longer exist.
func wfpDrift(eng wfpEngine, keys []wfp.GUID) (string, error) {
	gone := 0
	for _, k := range keys {
		ok, err := eng.FilterExists(k)
		if err != nil {
			return "", err
		}
		if !ok {
			gone++
		}
	}
	if gone > 0 {
		return fmt.Sprintf("%d of %d SecurityIQ firewall filters removed", gone, len(keys)), nil
	}
	return "", nil
}

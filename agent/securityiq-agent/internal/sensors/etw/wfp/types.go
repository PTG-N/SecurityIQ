// Package wfp holds the Windows Filtering Platform (fwpuclnt.dll) data
// structures and constants the agent passes to the user-mode WFP API, in
// their C memory layout, with no build tag.
//
// Why a separate, OS-neutral package: the structures are hand-written (no
// cgo, no SDK headers), and a wrong offset would corrupt a filter or crash
// the agent on Windows only. Here they are compiled and unit-tested on every
// runner: TestLayout pins each size and offset against the Windows SDK
// values for 64-bit Windows (amd64 and arm64 share the LLP64 layout for
// these types), both through unsafe.Sizeof/Offsetof of the Go structs and
// through an independent C layout calculation (layout.go).
//
// The structures are only meaningful on 64-bit targets: FWP_VALUE0 and
// FWP_CONDITION_VALUE0 carry a pointer-sized union, modelled as uintptr.
// layout64.go has compile-time checks for amd64 and arm64.
//
// Owner: windows lane. Used by internal/modules/respond (wfp_windows.go).
package wfp

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// GUID is a Windows GUID in its in-memory layout (16 bytes, 4-aligned).
type GUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

// ParseGUID parses "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" (braces optional).
func ParseGUID(s string) (GUID, error) {
	t := strings.TrimSuffix(strings.TrimPrefix(s, "{"), "}")
	p := strings.Split(t, "-")
	if len(p) != 5 || len(p[0]) != 8 || len(p[1]) != 4 || len(p[2]) != 4 || len(p[3]) != 4 || len(p[4]) != 12 {
		return GUID{}, fmt.Errorf("bad GUID %q", s)
	}
	d1, e1 := strconv.ParseUint(p[0], 16, 32)
	d2, e2 := strconv.ParseUint(p[1], 16, 16)
	d3, e3 := strconv.ParseUint(p[2], 16, 16)
	if e1 != nil || e2 != nil || e3 != nil {
		return GUID{}, fmt.Errorf("bad GUID %q", s)
	}
	g := GUID{Data1: uint32(d1), Data2: uint16(d2), Data3: uint16(d3)}
	rest := p[3] + p[4]
	for i := range g.Data4 {
		b, err := strconv.ParseUint(rest[2*i:2*i+2], 16, 8)
		if err != nil {
			return GUID{}, fmt.Errorf("bad GUID %q", s)
		}
		g.Data4[i] = byte(b)
	}
	return g, nil
}

// MustGUID is ParseGUID for constants.
func MustGUID(s string) GUID {
	g, err := ParseGUID(s)
	if err != nil {
		panic(err)
	}
	return g
}

func (g GUID) String() string {
	return fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
		g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1],
		g.Data4[2], g.Data4[3], g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7])
}

// IsZero reports whether g is the nil GUID.
func (g GUID) IsZero() bool { return g == GUID{} }

// Layer keys (fwpmu.h).
var (
	LayerALEAuthConnectV4    = MustGUID("{C38D57D1-05A7-4C33-904F-7FBCEEE60E82}")
	LayerALEAuthConnectV6    = MustGUID("{4A72393B-319F-44BC-84C3-BA54DCB3B6B4}")
	LayerALEAuthRecvAcceptV4 = MustGUID("{E1CD9FE7-F4B5-4273-96C0-592E487B8650}")
	LayerALEAuthRecvAcceptV6 = MustGUID("{A3B42C97-9F04-4672-B87E-CEE9C483257F}")
)

// Condition field keys (fwpmu.h). At the ALE layers the ICMP type and code
// travel in the local and remote port fields (FWPM_CONDITION_ICMP_TYPE /
// FWPM_CONDITION_ICMP_CODE are aliases of them).
var (
	CondIPRemoteAddress = MustGUID("{B235AE9A-1D64-49B8-A44C-5FF3D9095045}")
	CondIPRemotePort    = MustGUID("{C35A604D-D22B-4E1A-91B4-68F674EE674B}")
	CondIPLocalPort     = MustGUID("{0C1BA1AF-5765-453F-AF22-A8F791AC775B}")
	CondIPProtocol      = MustGUID("{3971EF2B-623E-4F9A-8CB1-6E79B806B9A7}")
	CondFlags           = MustGUID("{632CE23B-5167-435C-86D7-E903684AA80C}")
	// CondALEAppID is FWPM_CONDITION_ALE_APP_ID: the application identity
	// returned by FwpmGetAppIdFromFileName0 (an FWP_BYTE_BLOB holding the
	// NUL-terminated, lower-case NT device path in UTF-16LE).
	CondALEAppID = MustGUID("{D78E1E87-8644-4EA5-9437-D809ECEFC971}")
)

// FWP_DATA_TYPE values used by the agent.
const (
	DataEmpty      uint32 = 0
	DataUint8      uint32 = 1
	DataUint16     uint32 = 2
	DataUint32     uint32 = 3
	DataUint64     uint32 = 4
	DataByteBlob   uint32 = 12 // FWP_BYTE_BLOB_TYPE
	DataV4AddrMask uint32 = 0x100
	DataV6AddrMask uint32 = 0x101
)

// FWP_MATCH_TYPE values used by the agent.
const (
	MatchEqual       uint32 = 0
	MatchFlagsAllSet uint32 = 6
)

// FWP_ACTION_TYPE values (both terminating).
const (
	ActionBlock  uint32 = 0x00001001
	ActionPermit uint32 = 0x00001002
)

// Object flags.
const (
	ProviderFlagPersistent uint32 = 0x1 // FWPM_PROVIDER_FLAG_PERSISTENT
	SubLayerFlagPersistent uint32 = 0x1 // FWPM_SUBLAYER_FLAG_PERSISTENT
	FilterFlagPersistent   uint32 = 0x1 // FWPM_FILTER_FLAG_PERSISTENT
	// ConditionFlagIsLoopback is FWP_CONDITION_FLAG_IS_LOOPBACK.
	ConditionFlagIsLoopback uint32 = 0x1
)

// Return codes (fwpmu.h / winerror.h).
const (
	ErrAlreadyExists    uint32 = 0x80320009 // FWP_E_ALREADY_EXISTS
	ErrFilterNotFound   uint32 = 0x80320003 // FWP_E_FILTER_NOT_FOUND
	ErrProviderNotFound uint32 = 0x80320005 // FWP_E_PROVIDER_NOT_FOUND
	ErrSubLayerNotFound uint32 = 0x80320007 // FWP_E_SUBLAYER_NOT_FOUND
	ErrNotFound         uint32 = 0x80320008 // FWP_E_NOT_FOUND
	ErrInUse            uint32 = 0x8032000A // FWP_E_IN_USE
)

// RPCCAuthnWinNT is RPC_C_AUTHN_WINNT, the authentication service passed
// to FwpmEngineOpen0.
const RPCCAuthnWinNT = 10

// ByteBlob is FWP_BYTE_BLOB.
type ByteBlob struct {
	Size uint32
	Data *byte
}

// DisplayData0 is FWPM_DISPLAY_DATA0.
type DisplayData0 struct {
	Name        *uint16
	Description *uint16
}

// Provider0 is FWPM_PROVIDER0.
type Provider0 struct {
	ProviderKey  GUID
	DisplayData  DisplayData0
	Flags        uint32
	ProviderData ByteBlob
	ServiceName  *uint16
}

// SubLayer0 is FWPM_SUBLAYER0.
type SubLayer0 struct {
	SubLayerKey  GUID
	DisplayData  DisplayData0
	Flags        uint32
	ProviderKey  *GUID
	ProviderData ByteBlob
	Weight       uint16
}

// Value0 is FWP_VALUE0 and FWP_CONDITION_VALUE0: a type tag and a
// pointer-sized union. Integers up to 32 bits sit in the low bits; every
// other type (UINT64, byte blob, address-and-mask) is a pointer to memory
// the caller keeps alive for the duration of the call.
type Value0 struct {
	Type  uint32
	Value uintptr
}

// FilterCondition0 is FWPM_FILTER_CONDITION0.
type FilterCondition0 struct {
	FieldKey       GUID
	MatchType      uint32
	ConditionValue Value0
}

// Action0 is FWPM_ACTION0 (the filterType / calloutKey union is one GUID).
type Action0 struct {
	Type       uint32
	FilterType GUID
}

// Filter0 is FWPM_FILTER0.
type Filter0 struct {
	FilterKey           GUID
	DisplayData         DisplayData0
	Flags               uint32
	ProviderKey         *GUID
	ProviderData        ByteBlob
	LayerKey            GUID
	SubLayerKey         GUID
	Weight              Value0
	NumFilterConditions uint32
	FilterCondition     *FilterCondition0
	Action              Action0
	ProviderContext     [2]uint64 // union { UINT64 rawContext; GUID providerContextKey; }
	Reserved            *GUID
	FilterID            uint64
	EffectiveWeight     Value0
}

// V4AddrAndMask is FWP_V4_ADDR_AND_MASK. Address and mask are in host byte
// order (0x0A000001 is 10.0.0.1).
type V4AddrAndMask struct {
	Addr uint32
	Mask uint32
}

// V6AddrAndMask is FWP_V6_ADDR_AND_MASK (network byte order address).
type V6AddrAndMask struct {
	Addr         [16]byte
	PrefixLength uint8
}

// V4Mask encodes an IPv4 prefix. ok is false for an invalid or IPv6
// prefix.
func V4Mask(p netip.Prefix) (V4AddrAndMask, bool) {
	p = p.Masked()
	if !p.IsValid() || !p.Addr().Is4() {
		return V4AddrAndMask{}, false
	}
	a := p.Addr().As4()
	m := V4AddrAndMask{Addr: uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])}
	if p.Bits() > 0 {
		m.Mask = ^uint32(0) << (32 - p.Bits())
	}
	return m, true
}

// V6Mask encodes an IPv6 prefix. ok is false for an invalid or IPv4
// prefix.
func V6Mask(p netip.Prefix) (V6AddrAndMask, bool) {
	p = p.Masked()
	if !p.IsValid() || !p.Addr().Is6() || p.Addr().Is4In6() {
		return V6AddrAndMask{}, false
	}
	return V6AddrAndMask{Addr: p.Addr().As16(), PrefixLength: uint8(p.Bits())}, true
}

// MaxAppIDBytes bounds an application id (a device path in UTF-16 plus the
// terminator; 32767 characters is the NT path limit).
const MaxAppIDBytes = 65536

// ValidAppID checks the shape FwpmGetAppIdFromFileName0 returns: non-empty,
// even length, UTF-16LE ending in a NUL character, bounded.
func ValidAppID(b []byte) bool {
	n := len(b)
	return n >= 4 && n <= MaxAppIDBytes && n%2 == 0 && b[n-1] == 0 && b[n-2] == 0
}

// AppIDString decodes an application id for display (logs, records).
func AppIDString(b []byte) string {
	if !ValidAppID(b) {
		return ""
	}
	u := make([]rune, 0, len(b)/2)
	for i := 0; i+1 < len(b)-2; i += 2 {
		u = append(u, rune(uint16(b[i])|uint16(b[i+1])<<8))
	}
	return string(u)
}

package wfp

import (
	"net/netip"
	"reflect"
	"testing"
	"unsafe"
)

// sdk64 holds the sizes and offsets of 64-bit Windows (x64 and ARM64),
// from fwptypes.h / fwpmtypes.h with natural alignment.
var sdk64 = map[string]struct {
	size    uintptr
	offsets map[string]uintptr
}{
	"GUID":                   {16, nil},
	"FWP_BYTE_BLOB":          {16, map[string]uintptr{"size": 0, "data": 8}},
	"FWPM_DISPLAY_DATA0":     {16, nil},
	"FWP_VALUE0":             {16, map[string]uintptr{"type": 0, "union": 8}},
	"FWPM_FILTER_CONDITION0": {40, map[string]uintptr{"fieldKey": 0, "matchType": 16, "conditionValue": 24}},
	"FWPM_ACTION0":           {20, map[string]uintptr{"type": 0, "filterType": 4}},
	"FWPM_PROVIDER0": {64, map[string]uintptr{"providerKey": 0, "displayData": 16, "flags": 32,
		"providerData": 40, "serviceName": 56}},
	"FWPM_SUBLAYER0": {72, map[string]uintptr{"subLayerKey": 0, "displayData": 16, "flags": 32,
		"providerKey": 40, "providerData": 48, "weight": 64}},
	"FWPM_FILTER0": {200, map[string]uintptr{"filterKey": 0, "displayData": 16, "flags": 32,
		"providerKey": 40, "providerData": 48, "layerKey": 64, "subLayerKey": 80, "weight": 96,
		"numFilterConditions": 112, "filterCondition": 120, "action": 128, "providerContext": 152,
		"reserved": 168, "filterId": 176, "effectiveWeight": 184}},
	"FWP_V4_ADDR_AND_MASK": {8, map[string]uintptr{"addr": 0, "mask": 4}},
	"FWP_V6_ADDR_AND_MASK": {17, map[string]uintptr{"addr": 0, "prefixLength": 16}},
}

// TestCLayout64 checks the C calculation against the SDK values: this is
// the amd64 / arm64 layout whatever the host architecture.
func TestCLayout64(t *testing.T) {
	got := CStructs(8)
	for name, want := range sdk64 {
		l, ok := got[name]
		if !ok {
			t.Errorf("%s: not computed", name)
			continue
		}
		if l.Size != want.size {
			t.Errorf("%s: size %d, want %d", name, l.Size, want.size)
		}
		for f, off := range want.offsets {
			if l.Offsets[f] != off {
				t.Errorf("%s.%s: offset %d, want %d", name, f, l.Offsets[f], off)
			}
		}
	}
}

// goType maps each C struct to its Go type and C member → Go field names.
var goTypes = map[string]struct {
	typ    reflect.Type
	fields map[string]string
}{
	"GUID":                   {reflect.TypeOf(GUID{}), nil},
	"FWP_BYTE_BLOB":          {reflect.TypeOf(ByteBlob{}), map[string]string{"size": "Size", "data": "Data"}},
	"FWPM_DISPLAY_DATA0":     {reflect.TypeOf(DisplayData0{}), nil},
	"FWP_VALUE0":             {reflect.TypeOf(Value0{}), map[string]string{"type": "Type", "union": "Value"}},
	"FWPM_FILTER_CONDITION0": {reflect.TypeOf(FilterCondition0{}), map[string]string{"fieldKey": "FieldKey", "matchType": "MatchType", "conditionValue": "ConditionValue"}},
	"FWPM_ACTION0":           {reflect.TypeOf(Action0{}), map[string]string{"type": "Type", "filterType": "FilterType"}},
	"FWPM_PROVIDER0": {reflect.TypeOf(Provider0{}), map[string]string{"providerKey": "ProviderKey", "displayData": "DisplayData",
		"flags": "Flags", "providerData": "ProviderData", "serviceName": "ServiceName"}},
	"FWPM_SUBLAYER0": {reflect.TypeOf(SubLayer0{}), map[string]string{"subLayerKey": "SubLayerKey", "displayData": "DisplayData",
		"flags": "Flags", "providerKey": "ProviderKey", "providerData": "ProviderData", "weight": "Weight"}},
	"FWPM_FILTER0": {reflect.TypeOf(Filter0{}), map[string]string{"filterKey": "FilterKey", "displayData": "DisplayData",
		"flags": "Flags", "providerKey": "ProviderKey", "providerData": "ProviderData", "layerKey": "LayerKey",
		"subLayerKey": "SubLayerKey", "weight": "Weight", "numFilterConditions": "NumFilterConditions",
		"filterCondition": "FilterCondition", "action": "Action", "providerContext": "ProviderContext",
		"reserved": "Reserved", "filterId": "FilterID", "effectiveWeight": "EffectiveWeight"}},
	"FWP_V4_ADDR_AND_MASK": {reflect.TypeOf(V4AddrAndMask{}), map[string]string{"addr": "Addr", "mask": "Mask"}},
	// Go pads V6AddrAndMask to 17 bytes too (all members 1-aligned).
	"FWP_V6_ADDR_AND_MASK": {reflect.TypeOf(V6AddrAndMask{}), map[string]string{"addr": "Addr", "prefixLength": "PrefixLength"}},
}

// TestGoLayout checks the Go structs on this (64-bit) host against the SDK.
// On a 32-bit host it is skipped: the structs are 64-bit only (Is64).
func TestGoLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("Go structs model 64-bit Windows only")
	}
	if !Is64 {
		t.Fatal("Is64 false on a 64-bit build")
	}
	for name, want := range sdk64 {
		g, ok := goTypes[name]
		if !ok {
			t.Errorf("%s: no Go type", name)
			continue
		}
		if g.typ.Size() != want.size {
			t.Errorf("%s (%s): size %d, want %d", name, g.typ, g.typ.Size(), want.size)
		}
		for cf, off := range want.offsets {
			sf, ok := g.typ.FieldByName(g.fields[cf])
			if !ok {
				t.Errorf("%s.%s: no Go field %q", name, cf, g.fields[cf])
				continue
			}
			if sf.Offset != off {
				t.Errorf("%s.%s (%s): offset %d, want %d", name, cf, sf.Name, sf.Offset, off)
			}
		}
		// Every Go field is mapped, so a field added in Go but not in C fails.
		if g.fields != nil && g.typ.NumField() != len(g.fields) {
			t.Errorf("%s: %d Go fields, %d mapped", name, g.typ.NumField(), len(g.fields))
		}
	}
}

func TestGUIDRoundTrip(t *testing.T) {
	s := "{D78E1E87-8644-4EA5-9437-D809ECEFC971}"
	g, err := ParseGUID(s)
	if err != nil || g.String() != s || g.Data1 != 0xD78E1E87 || g.Data4[7] != 0x71 {
		t.Fatalf("%v %v %+v", g, err, g)
	}
	for _, bad := range []string{"", "{}", "D78E1E87-8644-4EA5-9437-D809ECEFC97", "X78E1E87-8644-4EA5-9437-D809ECEFC971"} {
		if _, err := ParseGUID(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestAddrMasks(t *testing.T) {
	m, ok := V4Mask(netip.MustParsePrefix("10.20.0.0/16"))
	if !ok || m.Addr != 0x0A140000 || m.Mask != 0xFFFF0000 {
		t.Errorf("v4 /16: %+v %v", m, ok)
	}
	m, _ = V4Mask(netip.MustParsePrefix("10.1.1.5/32"))
	if m.Addr != 0x0A010105 || m.Mask != 0xFFFFFFFF {
		t.Errorf("v4 /32: %+v", m)
	}
	m, _ = V4Mask(netip.MustParsePrefix("10.1.1.5/0"))
	if m.Mask != 0 || m.Addr != 0 {
		t.Errorf("v4 /0: %+v", m)
	}
	if _, ok := V4Mask(netip.MustParsePrefix("fd00::/8")); ok {
		t.Error("v6 prefix encoded as v4")
	}
	m6, ok := V6Mask(netip.MustParsePrefix("fd00:1::5/64"))
	if !ok || m6.PrefixLength != 64 || m6.Addr[0] != 0xfd || m6.Addr[15] != 0 {
		t.Errorf("v6: %+v %v", m6, ok)
	}
	if _, ok := V6Mask(netip.MustParsePrefix("10.0.0.0/8")); ok {
		t.Error("v4 prefix encoded as v6")
	}
}

func TestAppID(t *testing.T) {
	enc := func(s string) []byte {
		var b []byte
		for _, r := range s {
			b = append(b, byte(r), byte(r>>8))
		}
		return append(b, 0, 0)
	}
	id := enc(`\device\harddiskvolume3\program files\securityiq\agent.exe`)
	if !ValidAppID(id) || AppIDString(id) != `\device\harddiskvolume3\program files\securityiq\agent.exe` {
		t.Errorf("round trip: %q", AppIDString(id))
	}
	for _, bad := range [][]byte{nil, {0, 0}, {'a', 0, 'b'}, {'a', 0, 'b', 0}} {
		if ValidAppID(bad) {
			t.Errorf("%v accepted", bad)
		}
	}
}

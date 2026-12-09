package wfp

// An independent C layout calculation for the structures in types.go,
// parameterised by pointer size. TestLayout checks that (a) for 8-byte
// pointers it gives the Windows SDK sizes and offsets of 64-bit Windows
// (amd64 and arm64 lay these types out identically: LLP64, natural
// alignment, no packing pragmas in fwptypes.h / fwpmtypes.h), and (b) the
// Go structs have exactly those offsets when compiled for a 64-bit target.

// CField is one C struct member: its name, size and alignment.
type CField struct {
	Name  string
	Size  uintptr
	Align uintptr
}

// CLayout is a computed C struct layout.
type CLayout struct {
	Size    uintptr
	Align   uintptr
	Offsets map[string]uintptr
}

func alignUp(n, a uintptr) uintptr { return (n + a - 1) &^ (a - 1) }

// Layout applies the C rules: each member at the next multiple of its
// alignment, the struct aligned to its largest member and padded to it.
func Layout(fields []CField) CLayout {
	l := CLayout{Align: 1, Offsets: map[string]uintptr{}}
	var off uintptr
	for _, f := range fields {
		off = alignUp(off, f.Align)
		l.Offsets[f.Name] = off
		off += f.Size
		if f.Align > l.Align {
			l.Align = f.Align
		}
	}
	l.Size = alignUp(off, l.Align)
	return l
}

func member(name string, l CLayout) CField { return CField{name, l.Size, l.Align} }

// CStructs returns the C layouts of the WFP structures for a pointer size
// (8 on amd64/arm64, 4 on 386/arm).
func CStructs(ptr uintptr) map[string]CLayout {
	p := func(name string) CField { return CField{name, ptr, ptr} }
	u32 := func(name string) CField { return CField{name, 4, 4} }
	u64 := func(name string) CField { return CField{name, 8, 8} }
	guid := Layout([]CField{u32("Data1"), {"Data2", 2, 2}, {"Data3", 2, 2}, {"Data4", 8, 1}})
	blob := Layout([]CField{u32("size"), p("data")})
	display := Layout([]CField{p("name"), p("description")})
	// FWP_VALUE0's union holds pointers (UINT64*, FWP_BYTE_BLOB*, ...) and
	// values of at most 32 bits: its size and alignment are a pointer's.
	value := Layout([]CField{u32("type"), p("union")})
	cond := Layout([]CField{member("fieldKey", guid), u32("matchType"), member("conditionValue", value)})
	action := Layout([]CField{u32("type"), member("filterType", guid)})
	// union { UINT64 rawContext; GUID providerContextKey; }: size 16, align 8.
	provCtx := CLayout{Size: 16, Align: 8}
	return map[string]CLayout{
		"GUID":                   guid,
		"FWP_BYTE_BLOB":          blob,
		"FWPM_DISPLAY_DATA0":     display,
		"FWP_VALUE0":             value,
		"FWPM_FILTER_CONDITION0": cond,
		"FWPM_ACTION0":           action,
		"FWPM_PROVIDER0": Layout([]CField{member("providerKey", guid), member("displayData", display),
			u32("flags"), member("providerData", blob), p("serviceName")}),
		"FWPM_SUBLAYER0": Layout([]CField{member("subLayerKey", guid), member("displayData", display),
			u32("flags"), p("providerKey"), member("providerData", blob), {"weight", 2, 2}}),
		"FWPM_FILTER0": Layout([]CField{member("filterKey", guid), member("displayData", display),
			u32("flags"), p("providerKey"), member("providerData", blob), member("layerKey", guid),
			member("subLayerKey", guid), member("weight", value), u32("numFilterConditions"),
			p("filterCondition"), member("action", action), member("providerContext", provCtx),
			p("reserved"), u64("filterId"), member("effectiveWeight", value)}),
		"FWP_V4_ADDR_AND_MASK": Layout([]CField{u32("addr"), u32("mask")}),
		"FWP_V6_ADDR_AND_MASK": Layout([]CField{{"addr", 16, 1}, {"prefixLength", 1, 1}}),
	}
}

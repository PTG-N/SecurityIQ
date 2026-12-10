package prevent

import (
	"bytes"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestParseExeFixtures(t *testing.T) {
	p := buildPE(t, peOpts{})
	info := parseExe(p, bytes.NewReader(p), int64(len(p)))
	if info.pe == nil {
		t.Fatalf("PE fixture not parsed")
	}
	if info.pe.entryOffset != 0x210 || len(info.pe.sections) != 2 || !info.pe.is64 {
		t.Fatalf("pe = %+v", info.pe)
	}
	if !info.pe.imports["kernel32.dll"]["virtualalloc"] || info.pe.nFuncs != 2 {
		t.Fatalf("imports = %v", info.pe.imports)
	}
	p32 := buildPE(t, peOpts{is32: true, dll: true})
	if i := parseExe(p32, bytes.NewReader(p32), int64(len(p32))); i.pe == nil || i.pe.is64 || !i.pe.imports["kernel32.dll"]["createremotethread"] {
		t.Fatalf("pe32 = %+v", i.pe)
	}

	e := buildELF(t, nil)
	info = parseExe(e, bytes.NewReader(e), int64(len(e)))
	if info.elf == nil {
		t.Fatalf("ELF fixture not parsed")
	}
	if info.elf.entryOffset != 0x108 || !info.elf.imports["ptrace"] || !info.elf.libraries["libc.so.6"] {
		t.Fatalf("elf = %+v", info.elf)
	}

	m := buildMachO(t, nil)
	info = parseExe(m, bytes.NewReader(m), int64(len(m)))
	if info.macho == nil {
		t.Fatalf("Mach-O fixture not parsed")
	}
	if info.macho.entryOffset != 0x400 || !info.macho.imports["_ptrace"] || !info.macho.dylibs["/usr/lib/libSystem.B.dylib"] {
		t.Fatalf("macho = %+v", info.macho)
	}
}

func TestParseExeHostile(t *testing.T) {
	// Truncations and corruptions of every fixture must never panic and
	// never report an executable with garbage tables.
	for _, fx := range [][]byte{buildPE(t, peOpts{}), buildELF(t, nil), buildMachO(t, nil)} {
		for cut := 0; cut < len(fx); cut += 7 {
			b := fx[:cut]
			_ = parseExe(b, bytes.NewReader(b), int64(len(b)))
		}
		for i := 0; i < len(fx); i += 3 {
			b := append([]byte(nil), fx...)
			b[i] ^= 0xff
			_ = parseExe(b, bytes.NewReader(b), int64(len(b)))
		}
	}
	// A reader that claims a huge size is bounded by the read cap.
	p := buildPE(t, peOpts{})
	cr := &cappedReaderAt{r: bytes.NewReader(p), size: int64(len(p)), left: 16}
	if _, err := cr.ReadAt(make([]byte, 64), 0); err != errReadCap {
		t.Fatalf("cap not enforced: %v", err)
	}
}

const exeRules = `
import "pe"
import "elf"
import "macho"
import "math"

rule pe_inject : test {
    meta: severity = "high"
    condition:
        uint16(0) == 0x5A4D and pe.is_pe and pe.is_64bit() and not pe.is_dll() and
        pe.imports("kernel32.dll", "VirtualAlloc") and pe.imports("KERNEL32.DLL", "createremotethread") and
        pe.number_of_sections == 2 and pe.machine == pe.MACHINE_AMD64 and
        pe.entry_point == 0x210 and pe.subsystem == pe.SUBSYSTEM_WINDOWS_GUI
}
rule pe_dll { condition: pe.is_dll() and pe.is_32bit() and pe.imports("kernel32.dll") == 2 }
rule pe_upx { condition: pe.section_index("UPX0") >= 0 }
rule pe_packed {
    condition:
        pe.is_pe and math.entropy(pe.sections[0].raw_data_offset, pe.sections[0].raw_data_size) >= 7.0 and
        pe.sections[0].name == ".text"
}
rule pe_marker_at_entry {
    strings: $m = "SIQ-TEST-MALWARE-MARKER-7F3A2C"
    condition: $m and uint32(pe.entry_point - 0x10) == 0x2D514953
}
rule elf_ptrace { condition: elf.type == elf.ET_DYN and elf.machine == elf.EM_X86_64 and elf.imports("ptrace") and elf.has_library("libc.so.6") and elf.entry_point == 0x108 }
rule elf_text { condition: elf.sections[elf.section_index(".text")].size == 64 and elf.number_of_segments == 1 }
rule macho_ptrace { condition: macho.cputype == macho.CPU_TYPE_X86_64 and macho.filetype == macho.MH_EXECUTE and macho.has_import("_ptrace") and macho.has_dylib("/usr/lib/libSystem.B.dylib") and macho.entry_point == 0x400 }
rule not_pe { condition: not pe.is_pe and filesize > 0 }
rule big_endian { condition: uint32be(0) == 0x7F454C46 }
rule str_ops { condition: pe.sections[1].name iequals ".IDATA" and pe.sections[1].name startswith ".id" and pe.sections[1].name contains "dat" }
`

func TestExeRules(t *testing.T) {
	rs := mustCompile(t, exeRules)
	scan := func(b []byte) string {
		return strings.Join(matchedNames(rs.Scan(b, int64(len(b)))), ",")
	}
	if got := scan(buildPE(t, peOpts{})); got != "pe_inject,str_ops" {
		t.Errorf("pe: %s", got)
	}
	if got := scan(buildPE(t, peOpts{is32: true, dll: true})); got != "pe_dll,str_ops" {
		t.Errorf("pe dll: %s", got)
	}
	if got := scan(buildPE(t, peOpts{textName: "UPX0", noisyText: true})); got != "pe_inject,pe_upx,str_ops" {
		t.Errorf("upx: %s", got)
	}
	if got := scan(buildPE(t, peOpts{noisyText: true})); got != "pe_inject,pe_packed,str_ops" {
		t.Errorf("packed: %s", got)
	}
	if got := scan(buildPE(t, peOpts{textMarker: []byte("SIQ-TEST-MALWARE-MARKER-7F3A2C")})); got != "pe_inject,pe_marker_at_entry,str_ops" {
		t.Errorf("marker: %s", got)
	}
	if got := scan(buildELF(t, nil)); got != "big_endian,elf_ptrace,elf_text,not_pe" {
		t.Errorf("elf: %s", got)
	}
	if got := scan(buildMachO(t, nil)); got != "macho_ptrace,not_pe" {
		t.Errorf("macho: %s", got)
	}
	if got := scan([]byte("plain text, not an executable")); got != "not_pe" {
		t.Errorf("text: %s", got)
	}
}

func TestExeRulesOnTruncatedContent(t *testing.T) {
	// Module fields and math.entropy read the whole file through the
	// ReaderAt even when the rules saw only a prefix of it.
	dir := t.TempDir()
	p := buildPE(t, peOpts{noisyText: true, overlay: 1 << 20})
	path := filepath.Join(dir, "big.exe")
	writeFile(t, path, p)
	rs := mustCompile(t, exeRules)
	e := &Engine{Rules: rs, Hashes: NewHashSet()}
	r := e.ScanFile(path, Limits{MaxScanBytes: 0x300}, nil) // .idata is past the cap
	if !r.ContentTruncated {
		t.Fatal("expected truncated content")
	}
	var names []string
	for _, f := range r.Findings {
		names = append(names, f.Rule)
	}
	got := strings.Join(names, ",")
	if !strings.Contains(got, "pe_inject") || !strings.Contains(got, "pe_packed") {
		t.Fatalf("findings on truncated PE = %s", got)
	}
}

func TestExeRuleErrors(t *testing.T) {
	bad := []struct{ src, want string }{
		{`rule a { condition: pe.is_pe }`, "used but not imported"},
		{`import "pe" rule a { condition: pe.exports("x") }`, "pe.exports is not supported"},
		{`import "pe" rule a { condition: pe.imports() }`, "needs 1 arguments"},
		{`import "pe" rule a { condition: pe.imports(1) }`, "must be text"},
		{`import "pe" rule a { condition: pe.imports("a", "b", "c") }`, "at most 2 arguments"},
		{`import "pe" rule a { condition: pe.is_dll }`, "is a function"},
		{`import "pe" rule a { condition: pe.is_pe() }`, "is a field"},
		{`import "pe" rule a { condition: pe.sections[0].bogus == 1 }`, "has no field"},
		{`import "pe" rule a { condition: pe.sections["a"].name == "x" }`, "must be an integer"},
		{`import "pe" rule a { condition: pe.number_of_sections }`, "expected"},
		{`import "pe" rule a { condition: pe.sections[0].name < "x" }`, "only be compared with == and !="},
		{`import "pe" rule a { condition: pe.sections[0].name == 3 }`, "cannot compare"},
		{`import "pe" rule a { condition: "a" + 1 > 0 }`, "needs numbers"},
		{`import "math" rule a { condition: math.entropy(0, 1.5) > 1 }`, "must be integer"},
		{`rule a { condition: uint16(0) }`, "add a comparison operator"},
		{`rule a { condition: 7.5 }`, "bare number"},
		{`rule a { condition: filesize matches 1 }`, "'matches'"},
	}
	for _, tc := range bad {
		_, err := CompileRules(RuleSource{Name: "bad.yar", Text: tc.src})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: error %v, want %q", tc.src, err, tc.want)
		}
	}
}

func TestEntropyBudget(t *testing.T) {
	// Thousands of distinct entropy calls cost at most the per-file budget.
	var sb strings.Builder
	sb.WriteString("import \"math\"\n")
	for i := 0; i < 2000; i++ {
		sb.WriteString("rule e" + itoa(i))
		sb.WriteString(" { condition: math.entropy(" + itoa(i) + ", filesize - " + itoa(i) + ") > 9.0 }\n")
	}
	rs := mustCompile(t, sb.String())
	buf := make([]byte, 64<<10)
	ctx := newEvalCtx(buf, int64(len(buf)), nil)
	for _, r := range rs.rules {
		ctx.found = nil
		r.cond.eval(ctx)
	}
	if ctx.entropyOK < 0 {
		t.Fatalf("entropy budget overspent: %d", ctx.entropyOK)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestStarterPackerRules(t *testing.T) {
	rs, err := CompileRules(starterSources(t)...)
	if err != nil {
		t.Fatal(err)
	}
	upx := buildPE(t, peOpts{textName: "UPX0", dataName: "UPX1"})
	res := (&Engine{Rules: rs, Hashes: NewHashSet()}).ScanBytes("upx.exe", upx)
	if res.Verdict != VerdictSuspicious || topFinding(res).Rule != "SIQ_PE_UPX_Packed" {
		t.Fatalf("upx = %+v", res)
	}
	for _, clean := range [][]byte{buildPE(t, peOpts{}), buildPE(t, peOpts{noisyText: true}), buildELF(t, nil)} {
		if got := rs.Scan(clean, int64(len(clean))); len(got) != 0 {
			t.Errorf("clean executable matched %v", matchedNames(got))
		}
	}
}

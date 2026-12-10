package prevent

import (
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"io"
	"math"
	"strings"
)

// Typed condition expressions: integers, floats and text from filesize,
// uintN(offset) reads and the pe, elf, macho and math modules. Every node
// is pure and bounded: there are no loops, every module call does a fixed
// amount of work on data parsed once per file, and math.entropy draws on a
// per-file byte budget. Undefined values (a field of a file that is not a
// PE, an offset past the end) make every comparison false, as in YARA.

type vtype uint8

const (
	tyBool vtype = iota + 1
	tyInt
	tyFloat
	tyStr
)

func (t vtype) String() string {
	switch t {
	case tyBool:
		return "boolean"
	case tyInt:
		return "integer"
	case tyFloat:
		return "float"
	case tyStr:
		return "text"
	}
	return "value"
}

// value is the result of a non-boolean expression.
type value struct {
	def bool
	i   int64
	f   float64
	s   string
	isF bool
}

func vInt(i int64) value     { return value{def: true, i: i} }
func vFloat(f float64) value { return value{def: true, f: f, isF: true} }
func vStr(s string) value    { return value{def: true, s: s} }
func vBool(b bool) value {
	if b {
		return vInt(1)
	}
	return vInt(0)
}

var undef = value{}

func (v value) float() float64 {
	if v.isF {
		return v.f
	}
	return float64(v.i)
}

type valNode interface{ ev(c *evalCtx) value }

type (
	numLit   struct{ v value }
	strLit   struct{ s string }
	fileSize struct{}
	numArith struct {
		op   tokKind // tPlus or tMinus
		a, b valNode
	}
	readInt struct {
		n   int // bytes: 1, 2 or 4
		be  bool
		off valNode
	}
	modCall struct {
		fn   *modFunc
		args []valNode
	}
	modIndex struct {
		arr   *modArray
		idx   valNode
		field *arrField
	}
	// condTruthy turns a module result into a boolean: defined and non-zero.
	condTruthy struct{ x valNode }
	condCmp    struct {
		op   tokKind
		a, b valNode
		str  bool
	}
	condStrOp struct {
		op   string // contains, icontains, startswith, endswith, iequals
		a, b valNode
	}
)

func (n numLit) ev(*evalCtx) value   { return n.v }
func (n strLit) ev(*evalCtx) value   { return vStr(n.s) }
func (fileSize) ev(c *evalCtx) value { return vInt(c.filesize) }

func (n numArith) ev(c *evalCtx) value {
	a, b := n.a.ev(c), n.b.ev(c)
	if !a.def || !b.def {
		return undef
	}
	if a.isF || b.isF {
		if n.op == tPlus {
			return vFloat(a.float() + b.float())
		}
		return vFloat(a.float() - b.float())
	}
	if n.op == tPlus {
		return vInt(a.i + b.i)
	}
	return vInt(a.i - b.i)
}

func (n readInt) ev(c *evalCtx) value {
	o := n.off.ev(c)
	if !o.def || o.isF || o.i < 0 {
		return undef
	}
	var buf [4]byte
	if !c.readAt(buf[:n.n], o.i) {
		return undef
	}
	switch {
	case n.n == 1:
		return vInt(int64(buf[0]))
	case n.n == 2 && n.be:
		return vInt(int64(binary.BigEndian.Uint16(buf[:2])))
	case n.n == 2:
		return vInt(int64(binary.LittleEndian.Uint16(buf[:2])))
	case n.be:
		return vInt(int64(binary.BigEndian.Uint32(buf[:4])))
	}
	return vInt(int64(binary.LittleEndian.Uint32(buf[:4])))
}

func (n modCall) ev(c *evalCtx) value {
	var args [2]value
	for i, a := range n.args {
		args[i] = a.ev(c)
		if !args[i].def {
			return undef
		}
	}
	return n.fn.call(c, args[:len(n.args)])
}

func (n modIndex) ev(c *evalCtx) value {
	i := n.idx.ev(c)
	if !i.def || i.isF || i.i < 0 {
		return undef
	}
	secs := n.arr.items(c)
	if i.i >= int64(len(secs)) {
		return undef
	}
	return n.field.get(&secs[i.i])
}

func (n condTruthy) eval(c *evalCtx) bool {
	v := n.x.ev(c)
	if !v.def {
		return false
	}
	if v.isF {
		return v.f != 0
	}
	return v.i != 0
}

func (n condCmp) eval(c *evalCtx) bool {
	a, b := n.a.ev(c), n.b.ev(c)
	if !a.def || !b.def {
		return false
	}
	if n.str {
		switch n.op {
		case tEQ:
			return a.s == b.s
		case tNE:
			return a.s != b.s
		}
		return false
	}
	if a.isF || b.isF {
		x, y := a.float(), b.float()
		switch n.op {
		case tLT:
			return x < y
		case tLE:
			return x <= y
		case tGT:
			return x > y
		case tGE:
			return x >= y
		case tEQ:
			return x == y
		case tNE:
			return x != y
		}
		return false
	}
	return compareInt(n.op, a.i, b.i)
}

func (n condStrOp) eval(c *evalCtx) bool {
	a, b := n.a.ev(c), n.b.ev(c)
	if !a.def || !b.def {
		return false
	}
	switch n.op {
	case "contains":
		return strings.Contains(a.s, b.s)
	case "icontains":
		return strings.Contains(strings.ToLower(a.s), strings.ToLower(b.s))
	case "startswith":
		return strings.HasPrefix(a.s, b.s)
	case "endswith":
		return strings.HasSuffix(a.s, b.s)
	case "iequals":
		return strings.EqualFold(a.s, b.s)
	}
	return false
}

// strOps are the text operators supported after a text operand.
var strOps = map[string]bool{"contains": true, "icontains": true, "startswith": true, "endswith": true, "iequals": true}

// readInts are the integer-read functions: name -> (bytes, big endian).
var readInts = map[string]struct {
	n  int
	be bool
}{
	"uint8": {1, false}, "uint16": {2, false}, "uint32": {4, false},
	"uint16be": {2, true}, "uint32be": {4, true},
}

// ---- evaluation context -----------------------------------------------------

// entropyBase and entropyPerByte bound the bytes math.entropy may read per
// file: base + perByte * filesize, shared by every rule.
const (
	entropyBase    = 1 << 20
	entropyPerByte = 4
)

type evalCtx struct {
	found    []bool // per rule string
	filesize int64
	data     []byte      // content the strings were matched against
	ra       io.ReaderAt // the whole file (may be nil: then only data)

	exe       *exeInfo
	entropyOK int64
	entCache  map[[2]int64]float64
}

func newEvalCtx(data []byte, size int64, ra io.ReaderAt) *evalCtx {
	return &evalCtx{data: data, filesize: size, ra: ra, entropyOK: entropyBase + entropyPerByte*size}
}

// readAt fills p from offset off, from the content buffer when it covers
// the range and from the file otherwise.
func (c *evalCtx) readAt(p []byte, off int64) bool {
	if off < 0 || off+int64(len(p)) > c.filesize {
		return false
	}
	if off+int64(len(p)) <= int64(len(c.data)) {
		copy(p, c.data[off:])
		return true
	}
	if c.ra == nil {
		return false
	}
	n, err := c.ra.ReadAt(p, off)
	return n == len(p) && (err == nil || err == io.EOF)
}

func (c *evalCtx) exeInfo() *exeInfo {
	if c.exe == nil {
		var ra io.ReaderAt = c.ra
		if ra == nil || int64(len(c.data)) >= c.filesize {
			ra = byteReaderAt(c.data)
		}
		c.exe = parseExe(c.data, ra, c.filesize)
	}
	return c.exe
}

type byteReaderAt []byte

func (b byteReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= int64(len(b)) {
		return 0, io.EOF
	}
	n := copy(p, b[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// entropy is the Shannon entropy (bits per byte, 0..8) of size bytes at off.
func (c *evalCtx) entropy(off, size int64) value {
	if off < 0 || size <= 0 || off+size > c.filesize {
		return undef
	}
	key := [2]int64{off, size}
	if v, ok := c.entCache[key]; ok {
		return vFloat(v)
	}
	if size > c.entropyOK {
		return undef // per-file budget spent
	}
	c.entropyOK -= size
	var hist [256]int64
	if off+size <= int64(len(c.data)) {
		for _, b := range c.data[off : off+size] {
			hist[b]++
		}
	} else {
		if c.ra == nil {
			return undef
		}
		buf := make([]byte, 64<<10)
		for done := int64(0); done < size; {
			n := int64(len(buf))
			if size-done < n {
				n = size - done
			}
			if !c.readAt(buf[:n], off+done) {
				return undef
			}
			for _, b := range buf[:n] {
				hist[b]++
			}
			done += n
		}
	}
	e := 0.0
	for _, h := range hist {
		if h > 0 {
			p := float64(h) / float64(size)
			e -= p * math.Log2(p)
		}
	}
	if c.entCache == nil {
		c.entCache = map[[2]int64]float64{}
	}
	c.entCache[key] = e
	return vFloat(e)
}

// ---- module catalogue -----------------------------------------------------------

// modFunc is a module field (args == nil) or function.
type modFunc struct {
	ty      vtype
	args    []vtype // nil: a field, not callable; empty: a function of no args
	optArgs int     // trailing args that may be omitted
	ext     bool    // SecurityIQ extension, not in upstream YARA
	call    func(c *evalCtx, args []value) value
}

type arrField struct {
	ty  vtype
	get func(s *exeSection) value
}

type modArray struct {
	items  func(c *evalCtx) []exeSection
	fields map[string]*arrField
}

type yaraModule struct {
	funcs  map[string]*modFunc
	arrays map[string]*modArray
}

func konst(v int64) *modFunc {
	return &modFunc{ty: tyInt, call: func(*evalCtx, []value) value { return vInt(v) }}
}

func peField(ty vtype, f func(p *peInfo) value) *modFunc {
	return &modFunc{ty: ty, call: func(c *evalCtx, _ []value) value {
		if p := c.exeInfo().pe; p != nil {
			return f(p)
		}
		return undef
	}}
}

func elfField(f func(e *elfInfo) value) *modFunc {
	return &modFunc{ty: tyInt, call: func(c *evalCtx, _ []value) value {
		if e := c.exeInfo().elf; e != nil {
			return f(e)
		}
		return undef
	}}
}

func machoField(f func(m *machoInfo) value) *modFunc {
	return &modFunc{ty: tyInt, call: func(c *evalCtx, _ []value) value {
		if m := c.exeInfo().macho; m != nil {
			return f(m)
		}
		return undef
	}}
}

func offsetOrUndef(o int64) value {
	if o < 0 {
		return undef
	}
	return vInt(o)
}

func setHas(set map[string]bool, k string) value {
	if set == nil {
		return undef
	}
	return vBool(set[k])
}

func sectionFields() map[string]*arrField {
	return map[string]*arrField{
		"name":            {tyStr, func(s *exeSection) value { return vStr(s.name) }},
		"virtual_address": {tyInt, func(s *exeSection) value { return vInt(s.vaddr) }},
		"virtual_size":    {tyInt, func(s *exeSection) value { return vInt(s.vsize) }},
		"raw_data_offset": {tyInt, func(s *exeSection) value { return vInt(s.offset) }},
		"raw_data_size":   {tyInt, func(s *exeSection) value { return vInt(s.size) }},
		"characteristics": {tyInt, func(s *exeSection) value { return vInt(s.characteristics) }},
		// elf spelling
		"size":    {tyInt, func(s *exeSection) value { return vInt(s.size) }},
		"offset":  {tyInt, func(s *exeSection) value { return vInt(s.offset) }},
		"address": {tyInt, func(s *exeSection) value { return vInt(s.vaddr) }},
		"type":    {tyInt, func(s *exeSection) value { return vInt(s.characteristics) }},
	}
}

func sectionIndex(secs []exeSection, name string) value {
	for i := range secs {
		if secs[i].name == name {
			return vInt(int64(i))
		}
	}
	return undef
}

// modules is the closed catalogue of what conditions may use after
// `import "<name>"`. Anything not listed is a compile error.
var modules = map[string]*yaraModule{
	"pe": {
		funcs: map[string]*modFunc{
			"is_pe": {ty: tyBool, call: func(c *evalCtx, _ []value) value { return vBool(c.exeInfo().pe != nil) }},
			"is_dll": {ty: tyBool, args: []vtype{}, call: func(c *evalCtx, _ []value) value {
				if p := c.exeInfo().pe; p != nil {
					return vBool(p.characteristics&pe.IMAGE_FILE_DLL != 0)
				}
				return undef
			}},
			"is_32bit":                     {ty: tyBool, args: []vtype{}, call: func(c *evalCtx, _ []value) value { return peBits(c, false) }},
			"is_64bit":                     {ty: tyBool, args: []vtype{}, call: func(c *evalCtx, _ []value) value { return peBits(c, true) }},
			"machine":                      peField(tyInt, func(p *peInfo) value { return vInt(p.machine) }),
			"characteristics":              peField(tyInt, func(p *peInfo) value { return vInt(p.characteristics) }),
			"subsystem":                    peField(tyInt, func(p *peInfo) value { return vInt(p.subsystem) }),
			"timestamp":                    peField(tyInt, func(p *peInfo) value { return vInt(p.timestamp) }),
			"entry_point":                  peField(tyInt, func(p *peInfo) value { return offsetOrUndef(p.entryOffset) }),
			"entry_point_raw":              peField(tyInt, func(p *peInfo) value { return vInt(p.entryRVA) }),
			"number_of_sections":           peField(tyInt, func(p *peInfo) value { return vInt(int64(len(p.sections))) }),
			"number_of_imports":            peField(tyInt, func(p *peInfo) value { return peImportCount(p, false) }),
			"number_of_imported_functions": peField(tyInt, func(p *peInfo) value { return peImportCount(p, true) }),
			"imports": {ty: tyInt, args: []vtype{tyStr, tyStr}, optArgs: 1, call: func(c *evalCtx, a []value) value {
				p := c.exeInfo().pe
				if p == nil || p.imports == nil {
					return undef
				}
				fns := p.imports[strings.ToLower(a[0].s)]
				if len(a) == 1 {
					return vInt(int64(len(fns)))
				}
				return vBool(fns[strings.ToLower(a[1].s)])
			}},
			"section_index": {ty: tyInt, args: []vtype{tyStr}, call: func(c *evalCtx, a []value) value {
				if p := c.exeInfo().pe; p != nil {
					return sectionIndex(p.sections, a[0].s)
				}
				return undef
			}},
			"MACHINE_I386":          konst(pe.IMAGE_FILE_MACHINE_I386),
			"MACHINE_AMD64":         konst(pe.IMAGE_FILE_MACHINE_AMD64),
			"MACHINE_ARM":           konst(pe.IMAGE_FILE_MACHINE_ARM),
			"MACHINE_ARM64":         konst(pe.IMAGE_FILE_MACHINE_ARM64),
			"DLL":                   konst(pe.IMAGE_FILE_DLL),
			"EXECUTABLE_IMAGE":      konst(pe.IMAGE_FILE_EXECUTABLE_IMAGE),
			"SUBSYSTEM_NATIVE":      konst(pe.IMAGE_SUBSYSTEM_NATIVE),
			"SUBSYSTEM_WINDOWS_GUI": konst(pe.IMAGE_SUBSYSTEM_WINDOWS_GUI),
			"SUBSYSTEM_WINDOWS_CUI": konst(pe.IMAGE_SUBSYSTEM_WINDOWS_CUI),
			"SECTION_CNT_CODE":      konst(pe.IMAGE_SCN_CNT_CODE),
			"SECTION_MEM_EXECUTE":   konst(pe.IMAGE_SCN_MEM_EXECUTE),
			"SECTION_MEM_WRITE":     konst(pe.IMAGE_SCN_MEM_WRITE),
			"SECTION_MEM_READ":      konst(pe.IMAGE_SCN_MEM_READ),
		},
		arrays: map[string]*modArray{
			"sections": {items: func(c *evalCtx) []exeSection {
				if p := c.exeInfo().pe; p != nil {
					return p.sections
				}
				return nil
			}, fields: sectionFields()},
		},
	},
	"elf": {
		funcs: map[string]*modFunc{
			"type":               elfField(func(e *elfInfo) value { return vInt(e.typ) }),
			"machine":            elfField(func(e *elfInfo) value { return vInt(e.machine) }),
			"entry_point":        elfField(func(e *elfInfo) value { return offsetOrUndef(e.entryOffset) }),
			"number_of_sections": elfField(func(e *elfInfo) value { return vInt(int64(len(e.sections))) }),
			"number_of_segments": elfField(func(e *elfInfo) value { return vInt(e.nSegments) }),
			"section_index": {ty: tyInt, args: []vtype{tyStr}, ext: true, call: func(c *evalCtx, a []value) value {
				if e := c.exeInfo().elf; e != nil {
					return sectionIndex(e.sections, a[0].s)
				}
				return undef
			}},
			"imports": {ty: tyBool, args: []vtype{tyStr}, ext: true, call: func(c *evalCtx, a []value) value {
				if e := c.exeInfo().elf; e != nil {
					return setHas(e.imports, a[0].s)
				}
				return undef
			}},
			"has_library": {ty: tyBool, args: []vtype{tyStr}, ext: true, call: func(c *evalCtx, a []value) value {
				if e := c.exeInfo().elf; e != nil {
					return setHas(e.libraries, a[0].s)
				}
				return undef
			}},
			"ET_REL":     konst(int64(elf.ET_REL)),
			"ET_EXEC":    konst(int64(elf.ET_EXEC)),
			"ET_DYN":     konst(int64(elf.ET_DYN)),
			"EM_386":     konst(int64(elf.EM_386)),
			"EM_X86_64":  konst(int64(elf.EM_X86_64)),
			"EM_ARM":     konst(int64(elf.EM_ARM)),
			"EM_AARCH64": konst(int64(elf.EM_AARCH64)),
		},
		arrays: map[string]*modArray{
			"sections": {items: func(c *evalCtx) []exeSection {
				if e := c.exeInfo().elf; e != nil {
					return e.sections
				}
				return nil
			}, fields: sectionFields()},
		},
	},
	"macho": {
		funcs: map[string]*modFunc{
			"cputype":            machoField(func(m *machoInfo) value { return vInt(m.cputype) }),
			"filetype":           machoField(func(m *machoInfo) value { return vInt(m.filetype) }),
			"entry_point":        machoField(func(m *machoInfo) value { return offsetOrUndef(m.entryOffset) }),
			"number_of_segments": machoField(func(m *machoInfo) value { return vInt(m.nSegments) }),
			"has_import": {ty: tyBool, args: []vtype{tyStr}, call: func(c *evalCtx, a []value) value {
				if m := c.exeInfo().macho; m != nil {
					return setHas(m.imports, a[0].s)
				}
				return undef
			}},
			"has_dylib": {ty: tyBool, args: []vtype{tyStr}, call: func(c *evalCtx, a []value) value {
				if m := c.exeInfo().macho; m != nil {
					return setHas(m.dylibs, a[0].s)
				}
				return undef
			}},
			"CPU_TYPE_X86":    konst(int64(macho.Cpu386)),
			"CPU_TYPE_X86_64": konst(int64(macho.CpuAmd64)),
			"CPU_TYPE_ARM":    konst(int64(macho.CpuArm)),
			"CPU_TYPE_ARM64":  konst(int64(macho.CpuArm64)),
			"MH_EXECUTE":      konst(int64(macho.TypeExec)),
			"MH_DYLIB":        konst(int64(macho.TypeDylib)),
			"MH_BUNDLE":       konst(int64(macho.TypeBundle)),
		},
	},
	"math": {
		funcs: map[string]*modFunc{
			"entropy": {ty: tyFloat, args: []vtype{tyInt, tyInt}, call: func(c *evalCtx, a []value) value {
				return c.entropy(a[0].i, a[1].i)
			}},
		},
	},
}

func peBits(c *evalCtx, want64 bool) value {
	if p := c.exeInfo().pe; p != nil {
		return vBool(p.is64 == want64)
	}
	return undef
}

func peImportCount(p *peInfo, funcs bool) value {
	if p.imports == nil {
		return undef
	}
	if funcs {
		return vInt(int64(p.nFuncs))
	}
	return vInt(int64(len(p.imports)))
}

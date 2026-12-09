package prevent

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"errors"
	"io"
	"strings"
)

// Executable parsing for the pe, elf and macho rule modules. Everything here
// reads through a capped io.ReaderAt and recovers from panics in the
// standard library parsers, so a hostile file costs at most exeReadCap bytes
// of reads and never takes the agent down. A file that fails to parse is
// simply "not an executable" to the rules.

const (
	// exeReadCap bounds the bytes the parsers may read from one file
	// (headers, symbol and string tables, the import section). The
	// standard library allocates in step with what it reads, so this also
	// bounds memory.
	exeReadCap = 32 << 20
	// exeTableCap bounds any one table (import section, .dynsym, .dynstr)
	// before it is read.
	exeTableCap = 16 << 20
	// maxImports caps the imported symbols kept per file.
	maxImports = 20000
	// maxExeSections caps the sections reported per file.
	maxExeSections = 512
)

type exeSection struct {
	name            string
	vaddr, vsize    int64
	offset, size    int64
	characteristics int64 // PE characteristics or ELF section type
}

// exeInfo is what the rule modules can see of one executable. Exactly one
// of pe, elf, macho is set when format is not "".
type exeInfo struct {
	format string
	pe     *peInfo
	elf    *elfInfo
	macho  *machoInfo
}

type peInfo struct {
	machine         int64
	characteristics int64
	subsystem       int64
	timestamp       int64
	entryRVA        int64
	entryOffset     int64 // -1 when the entry point maps to no section
	is64            bool
	sections        []exeSection
	// imports: lower-case DLL name -> lower-case function names. nil when
	// the import table could not be read (imports are then undefined).
	imports map[string]map[string]bool
	nFuncs  int
}

type elfInfo struct {
	typ, machine int64
	entryOffset  int64
	nSegments    int64
	sections     []exeSection
	imports      map[string]bool // undefined dynamic symbols; nil when unreadable
	libraries    map[string]bool // DT_NEEDED; nil when unreadable
}

type machoInfo struct {
	cputype, filetype int64
	entryOffset       int64
	nSegments         int64
	imports           map[string]bool
	dylibs            map[string]bool
}

var errReadCap = errors.New("executable read cap reached")

// cappedReaderAt fails reads once the total reaches max.
type cappedReaderAt struct {
	r    io.ReaderAt
	size int64
	left int64
}

func (c *cappedReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= c.size {
		return 0, io.EOF
	}
	if int64(len(p)) > c.left {
		return 0, errReadCap
	}
	if rem := c.size - off; int64(len(p)) > rem {
		n, err := c.r.ReadAt(p[:rem], off)
		c.left -= int64(n)
		if err == nil {
			err = io.EOF
		}
		return n, err
	}
	n, err := c.r.ReadAt(p, off)
	c.left -= int64(n)
	return n, err
}

// exeFormat sniffs the magic at the start of head.
func exeFormat(head []byte) string {
	switch {
	case len(head) >= 64 && head[0] == 'M' && head[1] == 'Z':
		return "pe"
	case len(head) >= 52 && bytes.HasPrefix(head, []byte("\x7fELF")):
		return "elf"
	case len(head) >= 28:
		switch binary.LittleEndian.Uint32(head) {
		case macho.Magic32, macho.Magic64:
			return "macho"
		}
		switch binary.BigEndian.Uint32(head) {
		case macho.Magic32, macho.Magic64:
			return "macho"
		}
	}
	return ""
}

// parseExe parses an executable from ra (size bytes). head is the start of
// the file, used to sniff the format. It never panics.
func parseExe(head []byte, ra io.ReaderAt, size int64) (info *exeInfo) {
	info = &exeInfo{}
	f := exeFormat(head)
	if f == "" || ra == nil || size <= 0 {
		return info
	}
	defer func() {
		if recover() != nil {
			info = &exeInfo{} // malformed input: treat as not an executable
		}
	}()
	cr := &cappedReaderAt{r: ra, size: size, left: exeReadCap}
	switch f {
	case "pe":
		if p := parsePE(cr); p != nil {
			info.format, info.pe = f, p
		}
	case "elf":
		if e := parseELF(cr); e != nil {
			info.format, info.elf = f, e
		}
	case "macho":
		if m := parseMachO(cr); m != nil {
			info.format, info.macho = f, m
		}
	}
	return info
}

func parsePE(ra io.ReaderAt) *peInfo {
	f, err := pe.NewFile(ra)
	if err != nil {
		return nil
	}
	defer f.Close()
	p := &peInfo{machine: int64(f.Machine), characteristics: int64(f.Characteristics),
		timestamp: int64(f.TimeDateStamp), entryOffset: -1}
	var importRVA uint32
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		p.entryRVA, p.subsystem = int64(oh.AddressOfEntryPoint), int64(oh.Subsystem)
		if len(oh.DataDirectory) > pe.IMAGE_DIRECTORY_ENTRY_IMPORT {
			importRVA = oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress
		}
	case *pe.OptionalHeader64:
		p.is64 = true
		p.entryRVA, p.subsystem = int64(oh.AddressOfEntryPoint), int64(oh.Subsystem)
		if len(oh.DataDirectory) > pe.IMAGE_DIRECTORY_ENTRY_IMPORT {
			importRVA = oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress
		}
	default:
		return nil // an object file, not an image
	}
	importSecOK := false
	for i, s := range f.Sections {
		if i >= maxExeSections {
			break
		}
		vsize := int64(s.VirtualSize)
		if vsize == 0 {
			vsize = int64(s.Size)
		}
		p.sections = append(p.sections, exeSection{name: s.Name, vaddr: int64(s.VirtualAddress),
			vsize: vsize, offset: int64(s.Offset), size: int64(s.Size), characteristics: int64(s.Characteristics)})
		if p.entryOffset < 0 && p.entryRVA >= int64(s.VirtualAddress) && p.entryRVA < int64(s.VirtualAddress)+vsize {
			p.entryOffset = p.entryRVA - int64(s.VirtualAddress) + int64(s.Offset)
		}
		if importRVA != 0 && importRVA >= s.VirtualAddress && importRVA < s.VirtualAddress+uint32(vsize) {
			importSecOK = s.Size <= exeTableCap
		}
	}
	if importRVA == 0 {
		p.imports = map[string]map[string]bool{} // no import table: zero imports
	} else if importSecOK {
		if syms, err := f.ImportedSymbols(); err == nil {
			p.imports = map[string]map[string]bool{}
			for i, s := range syms {
				if i >= maxImports {
					break
				}
				fn, dll, ok := strings.Cut(s, ":")
				if !ok {
					continue
				}
				dll = strings.ToLower(dll)
				if p.imports[dll] == nil {
					p.imports[dll] = map[string]bool{}
				}
				p.imports[dll][strings.ToLower(fn)] = true
				p.nFuncs++
			}
		}
	}
	return p
}

func parseELF(ra io.ReaderAt) *elfInfo {
	f, err := elf.NewFile(ra)
	if err != nil {
		return nil
	}
	defer f.Close()
	e := &elfInfo{typ: int64(f.Type), machine: int64(f.Machine), entryOffset: -1, nSegments: int64(len(f.Progs))}
	for _, pr := range f.Progs {
		if pr.Type == elf.PT_LOAD && f.Entry >= pr.Vaddr && f.Entry < pr.Vaddr+pr.Filesz {
			e.entryOffset = int64(f.Entry - pr.Vaddr + pr.Off)
			break
		}
	}
	tablesOK := true
	for i, s := range f.Sections {
		if i < maxExeSections {
			e.sections = append(e.sections, exeSection{name: s.Name, vaddr: int64(s.Addr),
				vsize: int64(s.Size), offset: int64(s.Offset), size: int64(s.Size), characteristics: int64(s.Type)})
		}
		switch s.Type {
		case elf.SHT_DYNSYM, elf.SHT_STRTAB, elf.SHT_DYNAMIC:
			if s.Size > exeTableCap {
				tablesOK = false
			}
		}
	}
	if !tablesOK {
		return e
	}
	if f.SectionByType(elf.SHT_DYNSYM) == nil {
		e.imports, e.libraries = map[string]bool{}, map[string]bool{} // static binary
		return e
	}
	if syms, err := f.ImportedSymbols(); err == nil {
		e.imports = map[string]bool{}
		for i, s := range syms {
			if i >= maxImports {
				break
			}
			e.imports[s.Name] = true
		}
	}
	if libs, err := f.ImportedLibraries(); err == nil {
		e.libraries = map[string]bool{}
		for _, l := range libs {
			e.libraries[l] = true
		}
	}
	return e
}

// lcMain is LC_MAIN (LC_REQ_DYLD | 0x28), which debug/macho does not decode.
const lcMain = 0x80000028

func parseMachO(ra io.ReaderAt) *machoInfo {
	f, err := macho.NewFile(ra)
	if err != nil {
		return nil
	}
	defer f.Close()
	m := &machoInfo{cputype: int64(f.Cpu), filetype: int64(f.Type), entryOffset: -1}
	var textOff int64 = -1
	for _, l := range f.Loads {
		switch l := l.(type) {
		case *macho.Segment:
			m.nSegments++
			if l.Name == "__TEXT" {
				textOff = int64(l.Offset)
			}
		case macho.LoadBytes:
			raw := l.Raw()
			if len(raw) >= 16 && f.ByteOrder.Uint32(raw) == lcMain {
				m.entryOffset = int64(f.ByteOrder.Uint64(raw[8:16]))
			}
		}
	}
	if m.entryOffset >= 0 && textOff > 0 {
		m.entryOffset += textOff
	}
	if syms, err := f.ImportedSymbols(); err == nil {
		m.imports = map[string]bool{}
		for i, s := range syms {
			if i >= maxImports {
				break
			}
			m.imports[s] = true
		}
	}
	if libs, err := f.ImportedLibraries(); err == nil {
		m.dylibs = map[string]bool{}
		for _, l := range libs {
			m.dylibs[l] = true
		}
	}
	return m
}

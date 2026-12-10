package prevent

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"math/rand/v2"
	"testing"
)

// Harmless executable fixtures, generated in memory. They have valid
// headers and import tables but no runnable code: every byte of "code" is
// either zero or deterministic noise (for entropy tests).

type peOpts struct {
	dll        bool
	is32       bool
	textName   string // default ".text"
	dataName   string // default ".idata"
	noisyText  bool   // fill .text with pseudo-random bytes (entropy ~8)
	imports    []string
	textMarker []byte // placed at the start of .text
	overlay    int    // zero bytes appended after the last section
}

func buildPE(t testing.TB, o peOpts) []byte {
	t.Helper()
	if o.textName == "" {
		o.textName = ".text"
	}
	if o.dataName == "" {
		o.dataName = ".idata"
	}
	if o.imports == nil {
		o.imports = []string{"VirtualAlloc", "CreateRemoteThread"}
	}
	const (
		textRVA, textOff = 0x1000, 0x200
		idataRVA, idOff  = 0x2000, 0x400
		secSize          = 0x200
	)
	var b bytes.Buffer
	dos := make([]byte, 0x80)
	dos[0], dos[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(dos[0x3c:], 0x80)
	b.Write(dos)
	b.WriteString("PE\x00\x00")
	ch := uint16(pe.IMAGE_FILE_EXECUTABLE_IMAGE)
	if o.dll {
		ch |= pe.IMAGE_FILE_DLL
	}
	machine := uint16(pe.IMAGE_FILE_MACHINE_AMD64)
	optSize := uint16(240)
	if o.is32 {
		machine, optSize = pe.IMAGE_FILE_MACHINE_I386, 224
	}
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(binary.Write(&b, binary.LittleEndian, pe.FileHeader{Machine: machine, NumberOfSections: 2,
		TimeDateStamp: 0x5f000000, SizeOfOptionalHeader: optSize, Characteristics: ch}))
	var dd [16]pe.DataDirectory
	dd[pe.IMAGE_DIRECTORY_ENTRY_IMPORT] = pe.DataDirectory{VirtualAddress: idataRVA, Size: 40}
	if o.is32 {
		must(binary.Write(&b, binary.LittleEndian, pe.OptionalHeader32{Magic: 0x10b, AddressOfEntryPoint: textRVA + 0x10,
			ImageBase: 0x400000, SectionAlignment: 0x1000, FileAlignment: 0x200, SizeOfImage: 0x3000,
			SizeOfHeaders: 0x200, Subsystem: pe.IMAGE_SUBSYSTEM_WINDOWS_CUI, NumberOfRvaAndSizes: 16, DataDirectory: dd}))
	} else {
		must(binary.Write(&b, binary.LittleEndian, pe.OptionalHeader64{Magic: 0x20b, AddressOfEntryPoint: textRVA + 0x10,
			ImageBase: 0x140000000, SectionAlignment: 0x1000, FileAlignment: 0x200, SizeOfImage: 0x3000,
			SizeOfHeaders: 0x200, Subsystem: pe.IMAGE_SUBSYSTEM_WINDOWS_GUI, NumberOfRvaAndSizes: 16, DataDirectory: dd}))
	}
	sec := func(name string, rva, off uint32, ch uint32) pe.SectionHeader32 {
		var s pe.SectionHeader32
		copy(s.Name[:], name)
		s.VirtualSize, s.VirtualAddress, s.SizeOfRawData, s.PointerToRawData, s.Characteristics = secSize, rva, secSize, off, ch
		return s
	}
	must(binary.Write(&b, binary.LittleEndian, sec(o.textName, textRVA, textOff, pe.IMAGE_SCN_CNT_CODE|pe.IMAGE_SCN_MEM_EXECUTE|pe.IMAGE_SCN_MEM_READ)))
	must(binary.Write(&b, binary.LittleEndian, sec(o.dataName, idataRVA, idOff, pe.IMAGE_SCN_CNT_INITIALIZED_DATA|pe.IMAGE_SCN_MEM_READ|pe.IMAGE_SCN_MEM_WRITE)))
	out := make([]byte, idOff+secSize)
	copy(out, b.Bytes())

	text := out[textOff : textOff+secSize]
	if o.noisyText {
		r := rand.New(rand.NewPCG(7, 9))
		for i := range text {
			text[i] = byte(r.IntN(256))
		}
	}
	copy(text, o.textMarker)

	// Import table: one descriptor for KERNEL32.dll, hint/name entries.
	id := out[idOff : idOff+secSize]
	thunkSize := 8
	if o.is32 {
		thunkSize = 4
	}
	const oft, ft, name, names = 0x40, 0x80, 0xc0, 0xd0
	binary.LittleEndian.PutUint32(id[0:], idataRVA+oft)
	binary.LittleEndian.PutUint32(id[12:], idataRVA+name)
	binary.LittleEndian.PutUint32(id[16:], idataRVA+ft)
	copy(id[name:], "KERNEL32.dll\x00")
	at := names
	for i, fn := range o.imports {
		rva := uint64(idataRVA + at)
		for _, base := range []int{oft, ft} {
			if thunkSize == 8 {
				binary.LittleEndian.PutUint64(id[base+i*8:], rva)
			} else {
				binary.LittleEndian.PutUint32(id[base+i*4:], uint32(rva))
			}
		}
		copy(id[at+2:], fn+"\x00")
		at += 2 + len(fn) + 1
		if at%2 == 1 {
			at++
		}
	}
	if at > secSize || len(o.imports)*thunkSize > ft-oft-thunkSize {
		t.Fatal("too many fixture imports")
	}
	return append(out, make([]byte, o.overlay)...)
}

// buildELF builds a little-endian ELF64 x86-64 shared object with two
// undefined dynamic symbols and one DT_NEEDED entry.
func buildELF(t testing.TB, marker []byte) []byte {
	t.Helper()
	const base = 0x400000
	dynstr := []byte("\x00libc.so.6\x00ptrace\x00mprotect\x00")
	shstr := []byte("\x00.text\x00.dynstr\x00.dynsym\x00.dynamic\x00.shstrtab\x00")
	text := make([]byte, 64)
	copy(text, marker)
	var dynsym bytes.Buffer
	_ = binary.Write(&dynsym, binary.LittleEndian, elf.Sym64{})
	for _, off := range []uint32{11, 18} {
		_ = binary.Write(&dynsym, binary.LittleEndian, elf.Sym64{Name: off,
			Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC)})
	}
	var dyn bytes.Buffer
	_ = binary.Write(&dyn, binary.LittleEndian, elf.Dyn64{Tag: int64(elf.DT_NEEDED), Val: 1})
	_ = binary.Write(&dyn, binary.LittleEndian, elf.Dyn64{Tag: int64(elf.DT_NULL)})

	// Layout: header 64, phdr 56, then blobs at fixed offsets.
	offText, offStr, offSym, offDyn, offShstr, offSh := 0x100, 0x140, 0x180, 0x200, 0x240, 0x280
	out := make([]byte, offSh+6*64)
	copy(out[offText:], text)
	copy(out[offStr:], dynstr)
	copy(out[offSym:], dynsym.Bytes())
	copy(out[offDyn:], dyn.Bytes())
	copy(out[offShstr:], shstr)
	var h elf.Header64
	copy(h.Ident[:], "\x7fELF")
	h.Ident[elf.EI_CLASS], h.Ident[elf.EI_DATA], h.Ident[elf.EI_VERSION] = byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)
	h.Type, h.Machine, h.Version = uint16(elf.ET_DYN), uint16(elf.EM_X86_64), uint32(elf.EV_CURRENT)
	h.Entry, h.Phoff, h.Shoff = base+uint64(offText)+8, 64, uint64(offSh)
	h.Ehsize, h.Phentsize, h.Phnum, h.Shentsize, h.Shnum, h.Shstrndx = 64, 56, 1, 64, 6, 5
	var hb bytes.Buffer
	_ = binary.Write(&hb, binary.LittleEndian, h)
	_ = binary.Write(&hb, binary.LittleEndian, elf.Prog64{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_X),
		Off: 0, Vaddr: base, Paddr: base, Filesz: uint64(len(out)), Memsz: uint64(len(out)), Align: 0x1000})
	copy(out, hb.Bytes())
	secs := []elf.Section64{
		{},
		{Name: 1, Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC | elf.SHF_EXECINSTR), Addr: base + uint64(offText), Off: uint64(offText), Size: uint64(len(text)), Addralign: 16},
		{Name: 7, Type: uint32(elf.SHT_STRTAB), Flags: uint64(elf.SHF_ALLOC), Addr: base + uint64(offStr), Off: uint64(offStr), Size: uint64(len(dynstr)), Addralign: 1},
		{Name: 15, Type: uint32(elf.SHT_DYNSYM), Flags: uint64(elf.SHF_ALLOC), Addr: base + uint64(offSym), Off: uint64(offSym), Size: uint64(dynsym.Len()), Link: 2, Info: 1, Addralign: 8, Entsize: 24},
		{Name: 23, Type: uint32(elf.SHT_DYNAMIC), Flags: uint64(elf.SHF_ALLOC | elf.SHF_WRITE), Addr: base + uint64(offDyn), Off: uint64(offDyn), Size: uint64(dyn.Len()), Link: 2, Addralign: 8, Entsize: 16},
		{Name: 32, Type: uint32(elf.SHT_STRTAB), Off: uint64(offShstr), Size: uint64(len(shstr)), Addralign: 1},
	}
	var sb bytes.Buffer
	for _, s := range secs {
		_ = binary.Write(&sb, binary.LittleEndian, s)
	}
	copy(out[offSh:], sb.Bytes())
	return out
}

// buildMachO builds a thin x86-64 Mach-O executable with LC_MAIN, one
// dylib and two undefined symbols.
func buildMachO(t testing.TB, marker []byte) []byte {
	t.Helper()
	le := binary.LittleEndian
	var cmds bytes.Buffer
	var seg macho.Segment64
	seg.Cmd, seg.Len = macho.LoadCmdSegment64, 72
	copy(seg.Name[:], "__TEXT")
	seg.Addr, seg.Memsz, seg.Offset, seg.Filesz, seg.Maxprot, seg.Prot = 0x100000000, 0x1000, 0, 0x1000, 5, 5
	_ = binary.Write(&cmds, le, seg)
	// LC_MAIN: cmd, cmdsize, entryoff, stacksize
	_ = binary.Write(&cmds, le, []uint32{lcMain, 24})
	_ = binary.Write(&cmds, le, []uint64{0x400, 0})
	dylib := "/usr/lib/libSystem.B.dylib\x00"
	dlen := 24 + len(dylib)
	dlen = (dlen + 7) &^ 7
	_ = binary.Write(&cmds, le, macho.DylibCmd{Cmd: macho.LoadCmdDylib, Len: uint32(dlen), Name: 24})
	cmds.WriteString(dylib)
	cmds.Write(make([]byte, dlen-24-len(dylib)))
	const symOff, strOff = 0x800, 0x840
	strtab := []byte("\x00_ptrace\x00_dlopen\x00")
	_ = binary.Write(&cmds, le, macho.SymtabCmd{Cmd: macho.LoadCmdSymtab, Len: 24, Symoff: symOff, Nsyms: 2, Stroff: strOff, Strsize: uint32(len(strtab))})
	_ = binary.Write(&cmds, le, macho.DysymtabCmd{Cmd: macho.LoadCmdDysymtab, Len: 80, Iundefsym: 0, Nundefsym: 2})
	var hdr bytes.Buffer
	_ = binary.Write(&hdr, le, macho.FileHeader{Magic: macho.Magic64, Cpu: macho.CpuAmd64, SubCpu: 3,
		Type: macho.TypeExec, Ncmd: 5, Cmdsz: uint32(cmds.Len())})
	hdr.Write(make([]byte, 4)) // reserved (64-bit header)
	out := make([]byte, 0x1000)
	copy(out, hdr.Bytes())
	copy(out[hdr.Len():], cmds.Bytes())
	copy(out[0x400:], marker)
	var syms bytes.Buffer
	_ = binary.Write(&syms, le, macho.Nlist64{Name: 1, Type: 0x01}) // N_EXT, undefined
	_ = binary.Write(&syms, le, macho.Nlist64{Name: 9, Type: 0x01})
	copy(out[symOff:], syms.Bytes())
	copy(out[strOff:], strtab)
	return out
}

package esf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
)

// struct kinfo_proc (<sys/sysctl.h>) as returned by the kern.proc sysctls.
// darwin/amd64 and darwin/arm64 are both LP64 little-endian and lay the
// structure out identically: 648 bytes, struct extern_proc (296 bytes)
// followed by struct eproc (352 bytes). golang.org/x/sys/unix has the same
// size (SizeofKinfoProc = 0x288) on both architectures. kinfo_layout_test.go
// re-derives every offset below from a field-by-field mirror of the C
// structures.
const (
	KinfoProcSize = 648

	offStartSec  = 0   // kp_proc.p_un.p_starttime.tv_sec  (int64)
	offStartUsec = 8   // kp_proc.p_un.p_starttime.tv_usec (int32)
	offFlag      = 32  // kp_proc.p_flag (int32)
	offStat      = 36  // kp_proc.p_stat (int8)
	offPID       = 40  // kp_proc.p_pid  (int32)
	offComm      = 243 // kp_proc.p_comm [MAXCOMLEN+1]
	commLen      = 17
	offRUID      = 392 // kp_eproc.e_pcred.p_ruid (uint32)
	offEUID      = 420 // kp_eproc.e_ucred.cr_uid (uint32)
	offPPID      = 560 // kp_eproc.e_ppid (int32)
)

// p_flag and p_stat values used here (<sys/proc.h>).
const (
	pSystem = 0x00000200 // P_SYSTEM: kernel_task
	sZomb   = 5          // SZOMB
)

// Kinfo is the part of struct kinfo_proc the agent uses.
type Kinfo struct {
	PID   int64
	PPID  int64
	RUID  uint32
	EUID  uint32
	Comm  string // p_comm, at most 16 bytes
	Start time.Time
	Flag  int32
	Stat  int8
}

// System reports the kernel task (pid 0, P_SYSTEM).
func (k Kinfo) System() bool { return k.PID == 0 || k.Flag&pSystem != 0 }

// Zombie reports a process that has exited but not been reaped.
func (k Kinfo) Zombie() bool { return k.Stat == sZomb }

// ParseKinfoProcs decodes an array of struct kinfo_proc. The kernel always
// returns whole records; a length that is not a multiple of the record size
// means the layout assumption is wrong, so it is an error rather than a
// guess.
func ParseKinfoProcs(b []byte) ([]Kinfo, error) {
	if len(b)%KinfoProcSize != 0 {
		return nil, fmt.Errorf("kinfo_proc: %d bytes is not a multiple of %d", len(b), KinfoProcSize)
	}
	out := make([]Kinfo, 0, len(b)/KinfoProcSize)
	for off := 0; off < len(b); off += KinfoProcSize {
		out = append(out, parseKinfo(b[off:off+KinfoProcSize]))
	}
	return out, nil
}

func parseKinfo(r []byte) Kinfo {
	le := binary.LittleEndian
	k := Kinfo{
		PID:  int64(int32(le.Uint32(r[offPID:]))),
		PPID: int64(int32(le.Uint32(r[offPPID:]))),
		RUID: le.Uint32(r[offRUID:]),
		EUID: le.Uint32(r[offEUID:]),
		Comm: cString(r[offComm : offComm+commLen]),
		Flag: int32(le.Uint32(r[offFlag:])),
		Stat: int8(r[offStat]),
	}
	sec := int64(le.Uint64(r[offStartSec:]))
	usec := int64(int32(le.Uint32(r[offStartUsec:])))
	if sec > 0 {
		k.Start = time.Unix(sec, usec*1000).UTC()
	}
	return k
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// maxArgs and maxCmdLine bound what one process contributes to an event.
const (
	maxArgs    = 256
	MaxCmdLine = 4096
)

// ParseProcArgs2 decodes the kern.procargs2 buffer:
//
//	int32 argc | exec_path NUL | NUL padding | argv[0] NUL ... argv[argc-1] NUL | env...
//
// The environment is never read: it routinely holds secrets.
func ParseProcArgs2(b []byte) (exe string, argv []string, err error) {
	if len(b) < 4 {
		return "", nil, errors.New("procargs2: short buffer")
	}
	argc := int(int32(binary.LittleEndian.Uint32(b)))
	if argc < 0 {
		return "", nil, errors.New("procargs2: negative argc")
	}
	rest := b[4:]
	i := bytes.IndexByte(rest, 0)
	if i < 0 {
		return "", nil, errors.New("procargs2: unterminated executable path")
	}
	exe = string(rest[:i])
	rest = rest[i:]
	for len(rest) > 0 && rest[0] == 0 {
		rest = rest[1:]
	}
	for n := 0; n < argc && len(rest) > 0; n++ {
		j := bytes.IndexByte(rest, 0)
		if j < 0 {
			j = len(rest) // truncated buffer: keep what we have
		}
		if len(argv) < maxArgs {
			argv = append(argv, string(rest[:j]))
		}
		if j == len(rest) {
			break
		}
		rest = rest[j+1:]
	}
	return exe, argv, nil
}

// ProcInfo is one process as the sensors and responders see it.
type ProcInfo struct {
	PID   int64
	PPID  int64
	UID   int64 // real uid
	Name  string
	Comm  string
	Exe   string
	Args  []string
	Start time.Time
}

// newProcInfo merges a kinfo record with its kern.procargs2 data.
func newProcInfo(k Kinfo, exe string, argv []string) ProcInfo {
	p := ProcInfo{PID: k.PID, PPID: k.PPID, UID: int64(k.RUID), Comm: k.Comm, Exe: exe, Args: argv, Start: k.Start}
	p.Name = k.Comm
	if exe != "" {
		p.Name = path.Base(exe)
	}
	return p
}

// CmdLine joins the arguments with spaces, capped at MaxCmdLine bytes.
// Secret redaction is applied by the runtime when the event is emitted.
func (p ProcInfo) CmdLine() string {
	s := strings.Join(p.Args, " ")
	if len(s) > MaxCmdLine {
		s = s[:MaxCmdLine]
	}
	return s
}

// NameMatches reports whether want names this process: the executable's base
// name, or p_comm (which the kernel truncates to 16 bytes). The comparison is
// case-insensitive because the default APFS volume is.
func (p ProcInfo) NameMatches(want string) bool {
	if want == "" {
		return false
	}
	if p.Exe != "" && strings.EqualFold(path.Base(p.Exe), want) {
		return true
	}
	if p.Comm == "" {
		return false
	}
	if strings.EqualFold(p.Comm, want) {
		return true
	}
	return len(want) > 16 && len(p.Comm) == 16 && strings.EqualFold(p.Comm, want[:16])
}

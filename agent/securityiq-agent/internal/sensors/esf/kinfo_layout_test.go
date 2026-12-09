package esf

import (
	"encoding/hex"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"
)

// The types below mirror struct kinfo_proc from <sys/sysctl.h> and
// <sys/proc.h> field by field (as transcribed in golang.org/x/sys/unix
// ztypes_darwin_amd64.go and ztypes_darwin_arm64.go, which are identical).
// Go lays out these field types exactly as C does on any LP64 target, so
// building one here and reading it back through the offset constants checks
// those constants independently of how they were written.

type cTimeval struct {
	Sec  int64
	Usec int32
	_    [4]byte
}

type cItimerval struct{ Interval, Value cTimeval }

type cExternProc struct {
	Starttime  cTimeval
	Vmspace    uintptr
	Sigacts    uintptr
	Flag       int32
	Stat       int8
	Pid        int32
	Oppid      int32
	Dupfd      int32
	UserStack  uintptr
	ExitThread uintptr
	Debugger   int32
	Sigwait    int32
	Estcpu     uint32
	Cpticks    int32
	Pctcpu     uint32
	Wchan      uintptr
	Wmesg      uintptr
	Swtime     uint32
	Slptime    uint32
	Realtimer  cItimerval
	Rtime      cTimeval
	Uticks     uint64
	Sticks     uint64
	Iticks     uint64
	Traceflag  int32
	Tracep     uintptr
	Siglist    int32
	Textvp     uintptr
	Holdcnt    int32
	Sigmask    uint32
	Sigignore  uint32
	Sigcatch   uint32
	Priority   uint8
	Usrpri     uint8
	Nice       int8
	Comm       [17]byte
	Pgrp       uintptr
	Addr       uintptr
	Xstat      uint16
	Acflag     uint16
	Ru         uintptr
}

type cPcred struct {
	Lock   [72]int8
	Ucred  uintptr
	Ruid   uint32
	Svuid  uint32
	Rgid   uint32
	Svgid  uint32
	Refcnt int32
	_      [4]byte
}

type cUcred struct {
	Ref     int32
	Uid     uint32
	Ngroups int16
	Groups  [16]uint32
}

type cVmspace struct {
	Dummy  int32
	Dummy2 uintptr
	Dummy3 [5]int32
	Dummy4 [3]uintptr
}

type cEproc struct {
	Paddr   uintptr
	Sess    uintptr
	Pcred   cPcred
	Ucred   cUcred
	Vm      cVmspace
	Ppid    int32
	Pgid    int32
	Jobc    int16
	Tdev    int32
	Tpgid   int32
	Tsess   uintptr
	Wmesg   [8]byte
	Xsize   int32
	Xrssize int16
	Xccount int16
	Xswrss  int16
	Flag    int32
	Login   [12]byte
	Spare   [4]int32
	_       [4]byte
}

type cKinfoProc struct {
	Proc  cExternProc
	Eproc cEproc
}

func lp64(t *testing.T) {
	t.Helper()
	if unsafe.Sizeof(uintptr(0)) != 8 || runtime.GOARCH == "s390x" || runtime.GOARCH == "ppc64" {
		t.Skip("layout mirror needs a 64-bit little-endian host")
	}
}

func TestKinfoOffsetsMatchCLayout(t *testing.T) {
	lp64(t)
	var k cKinfoProc
	if got := unsafe.Sizeof(k); got != KinfoProcSize {
		t.Fatalf("sizeof(kinfo_proc) = %d, want %d", got, KinfoProcSize)
	}
	if got := unsafe.Sizeof(k.Proc); got != 296 {
		t.Fatalf("sizeof(extern_proc) = %d, want 296", got)
	}
	ep := unsafe.Offsetof(k.Eproc)
	checks := []struct {
		name string
		got  uintptr
		want int
	}{
		{"p_starttime.tv_sec", unsafe.Offsetof(k.Proc.Starttime), offStartSec},
		{"p_starttime.tv_usec", unsafe.Offsetof(k.Proc.Starttime) + unsafe.Offsetof(k.Proc.Starttime.Usec), offStartUsec},
		{"p_flag", unsafe.Offsetof(k.Proc.Flag), offFlag},
		{"p_stat", unsafe.Offsetof(k.Proc.Stat), offStat},
		{"p_pid", unsafe.Offsetof(k.Proc.Pid), offPID},
		{"p_comm", unsafe.Offsetof(k.Proc.Comm), offComm},
		{"e_pcred.p_ruid", ep + unsafe.Offsetof(k.Eproc.Pcred) + unsafe.Offsetof(k.Eproc.Pcred.Ruid), offRUID},
		{"e_ucred.cr_uid", ep + unsafe.Offsetof(k.Eproc.Ucred) + unsafe.Offsetof(k.Eproc.Ucred.Uid), offEUID},
		{"e_ppid", ep + unsafe.Offsetof(k.Eproc.Ppid), offPPID},
	}
	for _, c := range checks {
		if int(c.got) != c.want {
			t.Errorf("%s at %d, constant says %d", c.name, c.got, c.want)
		}
	}
}

func mirror(pid, ppid int32, ruid, euid uint32, comm string, start time.Time, stat int8, flag int32) []byte {
	var k cKinfoProc
	k.Proc.Pid, k.Eproc.Ppid = pid, ppid
	k.Eproc.Pcred.Ruid, k.Eproc.Ucred.Uid = ruid, euid
	copy(k.Proc.Comm[:], comm)
	k.Proc.Starttime.Sec, k.Proc.Starttime.Usec = start.Unix(), int32(start.Nanosecond()/1000)
	k.Proc.Stat, k.Proc.Flag = stat, flag
	// Noise in neighbouring fields must not leak into parsed values.
	k.Proc.Oppid, k.Eproc.Pgid, k.Proc.Nice = 7777, 8888, -5
	b := unsafe.Slice((*byte)(unsafe.Pointer(&k)), unsafe.Sizeof(k))
	return append([]byte(nil), b...)
}

func TestParseKinfoFromMirror(t *testing.T) {
	lp64(t)
	start := time.Date(2026, 12, 9, 10, 11, 12, 345678000, time.UTC)
	b := append(mirror(0, 0, 0, 0, "kernel_task", start, 2, pSystem),
		mirror(4242, 1, 501, 0, "a-very-long-process-name", start, 2, 0)...)
	b = append(b, mirror(77, 4242, 501, 501, "zombie", start, sZomb, 0)...)
	got, err := ParseKinfoProcs(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d records", len(got))
	}
	if !got[0].System() {
		t.Error("kernel_task not flagged as system")
	}
	p := got[1]
	if p.PID != 4242 || p.PPID != 1 || p.RUID != 501 || p.EUID != 0 {
		t.Errorf("ids: %+v", p)
	}
	// p_comm keeps MAXCOMLEN (16) bytes plus NUL; the mirror copied 17.
	if !strings.HasPrefix("a-very-long-process-name", p.Comm) || len(p.Comm) > 17 {
		t.Errorf("comm %q", p.Comm)
	}
	if !p.Start.Equal(start) {
		t.Errorf("start %v, want %v", p.Start, start)
	}
	if p.System() || p.Zombie() || !got[2].Zombie() {
		t.Error("flags misread")
	}
}

// testdata/kinfo_proc.hex holds two records (launchd and a user shell) in
// the byte layout shared by darwin/amd64 and darwin/arm64. It is a fixed
// fixture so a change to the parser cannot silently follow a change to the
// mirror above.
func TestParseKinfoFixtureBothArches(t *testing.T) {
	raw, err := os.ReadFile("testdata/kinfo_proc.hex")
	if err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(strings.Join(strings.Fields(string(raw)), ""))
	if err != nil {
		t.Fatal(err)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			got, err := ParseKinfoProcs(b)
			if err != nil {
				t.Fatal(err)
			}
			want := []Kinfo{
				{PID: 1, PPID: 0, RUID: 0, EUID: 0, Comm: "launchd", Stat: 2,
					Start: time.Date(2026, 12, 1, 8, 0, 0, 500000000, time.UTC)},
				{PID: 812, PPID: 811, RUID: 501, EUID: 501, Comm: "zsh", Stat: 2,
					Start: time.Date(2026, 12, 9, 9, 30, 15, 250000000, time.UTC)},
			}
			if len(got) != len(want) {
				t.Fatalf("got %d records", len(got))
			}
			for i := range want {
				g, w := got[i], want[i]
				if g.PID != w.PID || g.PPID != w.PPID || g.RUID != w.RUID || g.EUID != w.EUID ||
					g.Comm != w.Comm || g.Stat != w.Stat || !g.Start.Equal(w.Start) {
					t.Errorf("record %d = %+v, want %+v", i, g, w)
				}
			}
		})
	}
}

func TestParseKinfoRejectsPartialRecord(t *testing.T) {
	if _, err := ParseKinfoProcs(make([]byte, KinfoProcSize+3)); err == nil {
		t.Fatal("partial record accepted")
	}
	if got, err := ParseKinfoProcs(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty: %v %v", got, err)
	}
}

// TestWriteKinfoFixture regenerates the fixture: ESF_UPDATE_FIXTURE=1 go test -run WriteKinfo
func TestWriteKinfoFixture(t *testing.T) {
	if os.Getenv("ESF_UPDATE_FIXTURE") == "" {
		t.Skip("set ESF_UPDATE_FIXTURE=1 to regenerate testdata/kinfo_proc.hex")
	}
	lp64(t)
	b := append(mirror(1, 0, 0, 0, "launchd", time.Date(2026, 12, 1, 8, 0, 0, 500000000, time.UTC), 2, 0x4004),
		mirror(812, 811, 501, 501, "zsh", time.Date(2026, 12, 9, 9, 30, 15, 250000000, time.UTC), 2, 0x4004)...)
	var sb strings.Builder
	for i := 0; i < len(b); i += 32 {
		end := i + 32
		if end > len(b) {
			end = len(b)
		}
		sb.WriteString(hex.EncodeToString(b[i:end]))
		sb.WriteByte('\n')
	}
	if err := os.WriteFile("testdata/kinfo_proc.hex", []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

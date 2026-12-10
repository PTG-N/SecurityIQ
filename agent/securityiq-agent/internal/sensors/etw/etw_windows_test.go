//go:build windows

package etw

import (
	"net/netip"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// Struct sizes must match the Windows SDK exactly or the syscalls corrupt
// memory. Values are sizeof() from the SDK headers for 64-bit Windows.
func TestStructLayout(t *testing.T) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("layout checked on 64-bit only")
	}
	for name, c := range map[string]struct{ got, want uintptr }{
		"WNODE_HEADER":             {unsafe.Sizeof(wnodeHeader{}), 48},
		"EVENT_TRACE_PROPERTIES":   {unsafe.Sizeof(eventTraceProperties{}), 120},
		"EVENT_TRACE_HEADER":       {unsafe.Sizeof(eventTraceHeader{}), 48},
		"EVENT_TRACE":              {unsafe.Sizeof(eventTrace{}), 88},
		"TRACE_LOGFILE_HEADER":     {unsafe.Sizeof(traceLogfileHeader{}), 280},
		"EVENT_TRACE_LOGFILEW":     {unsafe.Sizeof(eventTraceLogfile{}), 448},
		"EVENT_HEADER":             {unsafe.Sizeof(eventHeader{}), 80},
		"EVENT_RECORD":             {unsafe.Sizeof(eventRecord{}), 112},
		"TRACE_EVENT_INFO(fixed)":  {unsafe.Sizeof(traceEventInfo{}), 112},
		"EVENT_PROPERTY_INFO":      {unsafe.Sizeof(eventPropertyInfo{}), 24},
		"PROPERTY_DATA_DESCRIPTOR": {unsafe.Sizeof(propertyDataDescriptor{}), 16},
		"ENABLE_TRACE_PARAMETERS":  {unsafe.Sizeof(enableTraceParameters{}), 48},
		"EVENT_FILTER_DESCRIPTOR":  {unsafe.Sizeof(eventFilterDescriptor{}), 16},
	} {
		if c.got != c.want {
			t.Errorf("%s: size %d, want %d", name, c.got, c.want)
		}
	}
	if off := unsafe.Offsetof(eventTraceLogfile{}.EventRecordCallback); off != 424 {
		t.Errorf("EventRecordCallback offset %d, want 424", off)
	}
	if off := unsafe.Offsetof(eventRecord{}.UserContext); off != 104 {
		t.Errorf("UserContext offset %d, want 104", off)
	}
}

func TestGUIDRoundTrip(t *testing.T) {
	g := MustGUID("{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}")
	if g.String() != "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}" {
		t.Fatal(g.String())
	}
	if _, err := ParseGUID("nope"); err == nil {
		t.Fatal("bad GUID accepted")
	}
}

func TestDecodeValue(t *testing.T) {
	if v := decodeValue(inUInt16, outPort, []byte{0x01, 0xBB}, 8); v != 443 {
		t.Fatalf("port %v", v)
	}
	if v := decodeValue(inUInt32, outIPv4, []byte{10, 0, 0, 1}, 8); v != netip.MustParseAddr("10.0.0.1") {
		t.Fatalf("ipv4 %v", v)
	}
	if v := decodeValue(inUnicodeString, 0, []byte{'h', 0, 'i', 0, 0, 0}, 8); v != "hi" {
		t.Fatalf("string %v", v)
	}
	if v := decodeValue(inAnsiString, 0, []byte("abc\x00zz"), 8); v != "abc" {
		t.Fatalf("ansi %v", v)
	}
	if v := decodeValue(inFileTime, 0, []byte{0, 0x80, 0x3e, 0xd5, 0xde, 0xb1, 0x9d, 0x01}, 8); v.(time.Time).Year() != 1970 {
		t.Fatalf("filetime %v", v)
	}
}

func TestDevicePathMapping(t *testing.T) {
	m := map[string]string{`\device\harddiskvolume3`: "C:", `\device\harddiskvolume30`: "D:"}
	for in, want := range map[string]string{
		`\Device\HarddiskVolume3\Windows\notepad.exe`: `C:\Windows\notepad.exe`,
		`\Device\HarddiskVolume30\data`:               `D:\data`,
		`\Device\Mup\server\share`:                    `\Device\Mup\server\share`,
	} {
		if got := mapDevicePath(m, in); got != want {
			t.Errorf("%s -> %s want %s", in, got, want)
		}
	}
	var d DevicePaths
	if got := d.ToDOS(`\??\C:\x`); got != `C:\x` {
		t.Fatal(got)
	}
}

func TestSnapshotAndSelf(t *testing.T) {
	snap, err := Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	self := uint32(os.Getpid())
	found := false
	for _, p := range snap {
		if p.PID == self {
			found = true
		}
	}
	if !found {
		t.Fatal("own process not in snapshot")
	}
	if p, err := ImagePath(self); err != nil || p == "" {
		t.Fatalf("image path %q %v", p, err)
	}
	if cl, err := CommandLine(self); err != nil || cl == "" {
		t.Fatalf("command line %q %v", cl, err)
	}
	if u, err := ProcessUser(self); err != nil || u == "" {
		t.Fatalf("user %q %v", u, err)
	}
}

// TestEvtNextEmpty: the answers wevtsvc gives to EvtNext on an empty pull
// subscription end a drain, not the subscription.
func TestEvtNextEmpty(t *testing.T) {
	for _, c := range []struct {
		errno uint32
		got   uint32
		want  bool
	}{
		{errorNoMoreItems, 0, true},
		{errorInvalidOperation, 0, true},
		{errorTimeout, 0, true},
		{errorInvalidOperation, 3, false},
		{5, 0, false}, // access denied
		{rpcSInvalidBound, 0, false},
	} {
		if evtNextEmpty(syscall.Errno(c.errno), c.got) != c.want {
			t.Errorf("errno %d got %d: want %v", c.errno, c.got, c.want)
		}
	}
}

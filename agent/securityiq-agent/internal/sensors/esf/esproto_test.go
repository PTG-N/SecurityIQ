package esf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// t0 is 2026-12-10T09:00:00Z in Unix ns.
const t0 int64 = 1796893200 * 1e9

func sampleProc(pid int32, path string) *ESProcess {
	return &ESProcess{
		PID: pid, PPID: 1, PIDVersion: 7, EUID: 501, EGID: 20,
		Path: path, StartTime: t0 - 5e9,
	}
}

// sampleMessages has one message per kind and event: the golden fixtures in
// testdata/esproto/ are their encodings, and the helper's own tests must
// produce the same bytes (design doc §4).
func sampleMessages() map[string]*Message {
	shell := sampleProc(4242, "/bin/zsh")
	shell.Flags = ProcPlatformBinary
	shell.SigningID = "com.apple.zsh"
	shell.CDHash = "0123456789abcdef0123456789abcdef01234567"
	curl := sampleProc(4242, "/usr/bin/curl")
	curl.Flags = ProcPlatformBinary
	curl.SigningID = "com.apple.curl"
	app := sampleProc(4243, "/Applications/Tool.app/Contents/MacOS/Tool")
	app.SigningID = "com.example.tool"
	app.TeamID = "ABCDE12345"
	app.CDHash = "fedcba9876543210fedcba9876543210fedcba98"
	lw := sampleProc(150, "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow")
	lw.Flags = ProcPlatformBinary
	lw.EUID = 0
	sshd := sampleProc(900, "/usr/sbin/sshd")
	sshd.Flags = ProcPlatformBinary
	sshd.EUID = 0

	return map[string]*Message{
		"hello": {Kind: KindHello, Seq: 1, Hello: &ESHello{
			HelperVersion: "1.0.0", ClientStatus: ClientOK, OSVersion: "macOS 15.2 (24C101)",
			Subscribed: 1<<EvExec | 1<<EvExit | 1<<EvCreate | 1<<EvWrite | 1<<EvRename | 1<<EvUnlink | 1<<EvMount,
		}},
		"hello_not_permitted": {Kind: KindHello, Seq: 1, Hello: &ESHello{
			HelperVersion: "1.0.0", ClientStatus: ClientNotPermitted, OSVersion: "macOS 14.7",
		}},
		"status": {Kind: KindStatus, Seq: 9, Status: &ESStatus{NotifyDropped: 3, AuthDefaulted: 1, QueueDepth: 12}},
		"notify_exec": {Kind: KindNotify, Seq: 2, Event: EvExec, Time: t0, Proc: shell, Target: curl,
			Args: []string{"curl", "-sS", "https://example.com", "--header", "Authorization: Bearer abc", ""}},
		"notify_exit": {Kind: KindNotify, Seq: 3, Event: EvExit, Time: t0 + 1e9, Proc: curl, ExitStatus: 6 << 8},
		"notify_create": {Kind: KindNotify, Seq: 4, Event: EvCreate, Time: t0, Proc: app,
			File: &ESFile{Path: "/Users/alex/Documents/report.docx"}},
		"notify_write": {Kind: KindNotify, Seq: 5, Event: EvWrite, Time: t0, Proc: app,
			File: &ESFile{Path: "/Users/alex/Documents/report.docx"}},
		"notify_rename": {Kind: KindNotify, Seq: 6, Event: EvRename, Time: t0, Proc: app,
			File: &ESFile{Path: "/Users/alex/Documents/report.docx", NewPath: "/Users/alex/Documents/report.docx.locked"}},
		"notify_unlink": {Kind: KindNotify, Seq: 7, Event: EvUnlink, Time: t0, Proc: app,
			File: &ESFile{Path: "/tmp/odd\nname", Flags: FilePathTruncated}},
		"notify_mount": {Kind: KindNotify, Seq: 8, Event: EvMount, Time: t0, Proc: sampleProc(300, "/usr/libexec/diskarbitrationd"),
			Mount: &ESMount{MountPoint: "/Volumes/USB", FSType: "msdos", Source: "/dev/disk4s1"}},
		"notify_lw_login": {Kind: KindNotify, Seq: 10, Event: EvSessionLogin, Time: t0, Proc: lw,
			Session: &ESSession{User: "alex", GraphicalID: 257}},
		"notify_lw_logout": {Kind: KindNotify, Seq: 11, Event: EvSessionLogout, Time: t0, Proc: lw,
			Session: &ESSession{User: "alex", GraphicalID: 257}},
		"notify_lw_lock": {Kind: KindNotify, Seq: 12, Event: EvSessionLock, Time: t0, Proc: lw,
			Session: &ESSession{User: "alex", GraphicalID: 257}},
		"notify_lw_unlock": {Kind: KindNotify, Seq: 13, Event: EvSessionUnlock, Time: t0, Proc: lw,
			Session: &ESSession{User: "alex", GraphicalID: 257}},
		"notify_auth_fail": {Kind: KindNotify, Seq: 14, Event: EvAuthenticate, Time: t0, Proc: sampleProc(500, "/usr/bin/sudo"),
			Session: &ESSession{User: "alex", AuthType: AuthOD, Success: false}},
		"notify_auth_touchid": {Kind: KindNotify, Seq: 15, Event: EvAuthenticate, Time: t0, Proc: lw,
			Session: &ESSession{AuthType: AuthTouchID, Success: true}},
		"notify_ssh_login": {Kind: KindNotify, Seq: 16, Event: EvSSHLogin, Time: t0, Proc: sshd,
			Session: &ESSession{User: "alex", Success: true, Remote: "192.0.2.10"}},
		"notify_ssh_logout": {Kind: KindNotify, Seq: 17, Event: EvSSHLogout, Time: t0, Proc: sshd,
			Session: &ESSession{User: "alex", Remote: "192.0.2.10"}},
		"auth_exec": {Kind: KindAuthExec, Seq: 18, Event: EvExec, Time: t0, Deadline: t0 + 15e9,
			Proc: shell, Target: &ESProcess{PID: 4242, PPID: 1, PIDVersion: 8, EUID: 501, EGID: 20,
				Path: "/tmp/xmrig", StartTime: t0 - 5e9}, Args: []string{"xmrig", "-o", "pool"}},
		"verdict_allow_cache": {Kind: KindVerdict, Seq: 18, Verdict: &ESVerdict{Result: ResultAllow, Cache: true}},
		"verdict_deny":        {Kind: KindVerdict, Seq: 18, Verdict: &ESVerdict{Result: ResultDeny}},
		"clear_cache":         {Kind: KindClearCache, Seq: 2},
		"mode":                {Kind: KindMode, Seq: 1, Mode: &ESMode{AuthExec: true}},
	}
}

func sampleNames() []string {
	var n []string
	for k := range sampleMessages() {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

func dirOf(m *Message) Direction {
	d, _ := m.Kind.direction()
	return d
}

func TestESRoundTrip(t *testing.T) {
	for name, m := range sampleMessages() {
		b, err := EncodeFrame(m)
		if err != nil {
			t.Fatalf("%s: encode: %v", name, err)
		}
		got, err := DecodeFrame(b, dirOf(m))
		if err != nil {
			t.Fatalf("%s: decode: %v", name, err)
		}
		if !reflect.DeepEqual(got, m) {
			t.Errorf("%s: round trip\n got %+v\nwant %+v", name, got, m)
		}
		r, err := ReadFrame(bytes.NewReader(b), dirOf(m))
		if err != nil || !reflect.DeepEqual(r, m) {
			t.Errorf("%s: ReadFrame: %v", name, err)
		}
	}
}

// TestWriteESFixtures regenerates testdata/esproto/*.hex:
// ESF_UPDATE_FIXTURE=1 go test -run WriteESFixtures
func TestWriteESFixtures(t *testing.T) {
	if os.Getenv("ESF_UPDATE_FIXTURE") == "" {
		t.Skip("set ESF_UPDATE_FIXTURE=1 to regenerate testdata/esproto/")
	}
	if err := os.MkdirAll("testdata/esproto", 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range sampleNames() {
		b, err := EncodeFrame(sampleMessages()[name])
		if err != nil {
			t.Fatal(err)
		}
		writeHexFixture(t, filepath.Join("testdata/esproto", name+".hex"), b)
	}
}

// The fixtures are the cross-language contract: the encoder must keep
// producing them byte for byte, and they must decode to the samples.
func TestESGoldenFixtures(t *testing.T) {
	samples := sampleMessages()
	files, _ := filepath.Glob("testdata/esproto/*.hex")
	if len(files) != len(samples) {
		t.Fatalf("%d fixtures for %d samples", len(files), len(samples))
	}
	for _, name := range sampleNames() {
		m := samples[name]
		want := readHexFixture(t, filepath.Join("testdata/esproto", name+".hex"))
		got, err := EncodeFrame(m)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: encoding differs from the golden fixture", name)
		}
		dec, err := DecodeFrame(want, dirOf(m))
		if err != nil || !reflect.DeepEqual(dec, m) {
			t.Errorf("%s: fixture decodes to %+v, %v", name, dec, err)
		}
	}
}

// A frame assembled by hand from the spec, independent of the encoder.
func TestESHandBuiltFrames(t *testing.T) {
	verdict := []byte{
		'S', 'Q', 'E', 'S', 1, 16, 0, 0, 19, 0, 0, 0, // header: v1, kind 16, payload 19
		0x01, 8, 0, 18, 0, 0, 0, 0, 0, 0, 0, // seq 18
		0x90, 1, 0, 2, // result deny
		0x91, 1, 0, 0, // cache false
	}
	m, err := DecodeFrame(verdict, FromAgent)
	if err != nil {
		t.Fatal(err)
	}
	if m.Seq != 18 || m.Verdict.Result != ResultDeny || m.Verdict.Cache {
		t.Fatalf("%+v %+v", m, m.Verdict)
	}
	enc, _ := EncodeFrame(sampleMessages()["verdict_deny"])
	if !bytes.Equal(enc, verdict) {
		t.Fatalf("encoder: %x\n   spec: %x", enc, verdict)
	}
}

// ---- negative cases ----

type tlv struct {
	tag uint8
	val []byte
}

// rawFrame builds a frame without any validation.
func rawFrame(kind Kind, fields ...tlv) []byte {
	var p []byte
	for _, f := range fields {
		p = append(p, f.tag)
		p = binary.LittleEndian.AppendUint16(p, uint16(len(f.val)))
		p = append(p, f.val...)
	}
	h := []byte(ProtoMagic)
	h = append(h, ProtoVersion, byte(kind), 0, 0)
	h = binary.LittleEndian.AppendUint32(h, uint32(len(p)))
	return append(h, p...)
}

// fieldsOf splits a valid encoded frame back into its fields.
func fieldsOf(t *testing.T, b []byte) []tlv {
	t.Helper()
	fs, err := splitFields(b[HeaderSize:])
	if err != nil {
		t.Fatal(err)
	}
	out := make([]tlv, len(fs))
	for i, f := range fs {
		out[i] = tlv{f.tag, append([]byte(nil), f.val...)}
	}
	return out
}

func replace(fs []tlv, tag uint8, val []byte) []tlv {
	out := append([]tlv(nil), fs...)
	for i := range out {
		if out[i].tag == tag {
			out[i].val = val
		}
	}
	return out
}

func without(fs []tlv, tag uint8) []tlv {
	var out []tlv
	for _, f := range fs {
		if f.tag != tag {
			out = append(out, f)
		}
	}
	return out
}

func with(fs []tlv, f tlv) []tlv {
	out := append(append([]tlv(nil), fs...), f)
	sort.Slice(out, func(i, j int) bool { return out[i].tag < out[j].tag })
	return out
}

func truncField() []byte {
	b := append(rawFrame(KindClearCache), 0x01, 8)
	binary.LittleEndian.PutUint32(b[8:12], 2)
	return b
}

func le64b(x int64) []byte  { return binary.LittleEndian.AppendUint64(nil, uint64(x)) }
func le32b(x uint32) []byte { return binary.LittleEndian.AppendUint32(nil, x) }

func TestESDecodeRejects(t *testing.T) {
	s := sampleMessages()
	enc := func(name string) []byte {
		b, err := EncodeFrame(s[name])
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	execF := fieldsOf(t, enc("notify_exec"))
	authF := fieldsOf(t, enc("auth_exec"))
	unlinkF := fieldsOf(t, enc("notify_unlink"))
	helloF := fieldsOf(t, enc("hello"))
	verdictF := fieldsOf(t, enc("verdict_deny"))
	ssh := fieldsOf(t, enc("notify_ssh_login"))

	mutHeader := func(name string, off int, v byte) []byte {
		b := enc(name)
		b[off] = v
		return b
	}
	long := enc("notify_exec")
	binary.LittleEndian.PutUint32(long[8:12], MaxPayload+1)

	cases := []struct {
		name string
		b    []byte
		dir  Direction
		want string
	}{
		{"empty", nil, FromHelper, "shorter than header"},
		{"magic", mutHeader("notify_exec", 0, 'X'), FromHelper, "bad magic"},
		{"version", mutHeader("notify_exec", 4, 2), FromHelper, "unsupported version"},
		{"kind", mutHeader("notify_exec", 5, 99), FromHelper, "unknown kind"},
		{"direction", enc("notify_exec"), FromAgent, "not allowed in this direction"},
		{"verdict from helper", enc("verdict_deny"), FromHelper, "not allowed in this direction"},
		{"header flags", mutHeader("notify_exec", 6, 1), FromHelper, "reserved header flags"},
		{"length over max", long, FromHelper, "over limit"},
		{"length mismatch", append(enc("notify_exec"), 0), FromHelper, "header says"},
		{"truncated field", truncField(), FromAgent, "truncated field"},
		{"out of order", rawFrame(KindNotify, append(append([]tlv{}, execF[1]), execF[0])...), FromHelper, "out of order"},
		{"duplicate", rawFrame(KindNotify, append([]tlv{execF[0]}, execF...)...), FromHelper, "out of order or repeated"},
		{"unknown tag", rawFrame(KindNotify, with(execF, tlv{0x3f, []byte{1}})...), FromHelper, "not allowed"},
		{"tag of other event", rawFrame(KindNotify, with(unlinkF, tlv{tExitStatus, le32b(0)})...), FromHelper, "not allowed"},
		{"missing required", rawFrame(KindNotify, without(execF, tTargetBase+pPath)...), FromHelper, "required tag 0x26"},
		{"missing event", rawFrame(KindNotify, without(execF, tEvent)...), FromHelper, "not allowed in kind"},
		{"unknown event", rawFrame(KindNotify, replace(execF, tEvent, []byte{99, 0})...), FromHelper, "unknown event"},
		{"event in hello", rawFrame(KindHello, with(helloF, tlv{tEvent, []byte{1, 0}})...), FromHelper, "not allowed"},
		{"seq zero", rawFrame(KindNotify, replace(execF, tSeq, make([]byte, 8))...), FromHelper, "seq must be"},
		{"short int", rawFrame(KindNotify, replace(execF, tProcBase+pPID, []byte{1, 0})...), FromHelper, "want 4 bytes"},
		{"negative pid", rawFrame(KindNotify, replace(execF, tProcBase+pPID, le32b(0xffffffff))...), FromHelper, "negative"},
		{"time zero", rawFrame(KindNotify, replace(execF, tTime, le64b(0))...), FromHelper, "out of range"},
		{"time far future", rawFrame(KindNotify, replace(execF, tTime, le64b(1<<63-1))...), FromHelper, "out of range"},
		{"reserved proc flags", rawFrame(KindNotify, replace(execF, tProcBase+pFlags, []byte{0x80})...), FromHelper, "reserved process flags"},
		{"relative path", rawFrame(KindNotify, replace(execF, tProcBase+pPath, []byte("bin/zsh"))...), FromHelper, "not absolute"},
		{"NUL in path", rawFrame(KindNotify, replace(execF, tProcBase+pPath, []byte("/bin/z\x00sh"))...), FromHelper, "NUL"},
		{"path too long", rawFrame(KindNotify, replace(execF, tProcBase+pPath, append([]byte("/"), bytes.Repeat([]byte("a"), MaxPathLen)...))...), FromHelper, "out of range"},
		{"empty optional", rawFrame(KindNotify, replace(execF, tProcBase+pSigningID, nil)...), FromHelper, "out of range"},
		{"signing id control", rawFrame(KindNotify, replace(execF, tProcBase+pSigningID, []byte("com.\x1b[31m"))...), FromHelper, "control character"},
		{"signing id bad utf8", rawFrame(KindNotify, replace(execF, tProcBase+pSigningID, []byte{'a', 0xff})...), FromHelper, "UTF-8"},
		{"team id lower", rawFrame(KindNotify, with(execF, tlv{tProcBase + pTeamID, []byte("abcde12345")})...), FromHelper, "not A-Z0-9"},
		{"team id length", rawFrame(KindNotify, with(execF, tlv{tProcBase + pTeamID, []byte("ABC")})...), FromHelper, "10 characters"},
		{"cdhash length", rawFrame(KindNotify, replace(execF, tProcBase+pCDHash, make([]byte, 19))...), FromHelper, "20 bytes"},
		{"exec pid mismatch", rawFrame(KindNotify, replace(execF, tTargetBase+pPID, le32b(1))...), FromHelper, "differs"},
		{"args zero count", rawFrame(KindNotify, replace(execF, tArgs, []byte{0, 0})...), FromHelper, "argument count"},
		{"args trailing", rawFrame(KindNotify, replace(execF, tArgs, []byte{1, 0, 1, 0, 'a', 'b'})...), FromHelper, "trailing"},
		{"args past end", rawFrame(KindNotify, replace(execF, tArgs, []byte{1, 0, 9, 0, 'a'})...), FromHelper, "past end"},
		{"args NUL", rawFrame(KindNotify, replace(execF, tArgs, []byte{1, 0, 2, 0, 'a', 0})...), FromHelper, "NUL"},
		{"file flags reserved", rawFrame(KindNotify, replace(unlinkF, tFileFlags, []byte{0x10})...), FromHelper, "reserved file flags"},
		{"new-path flag on unlink", rawFrame(KindNotify, replace(unlinkF, tFileFlags, []byte{FileNewPathTruncated})...), FromHelper, "non-rename"},
		{"bool 2", rawFrame(KindNotify, replace(ssh, tSuccess, []byte{2})...), FromHelper, "0 or 1"},
		{"remote with space", rawFrame(KindNotify, replace(ssh, tRemote, []byte("1.2.3.4 x"))...), FromHelper, "not printable"},
		{"user control", rawFrame(KindNotify, replace(ssh, tUser, []byte("al\nex"))...), FromHelper, "control character"},
		{"deadline before time", rawFrame(KindAuthExec, replace(authF, tDeadline, le64b(t0-1))...), FromHelper, "deadline window"},
		{"deadline too far", rawFrame(KindAuthExec, replace(authF, tDeadline, le64b(t0+11*60*1e9))...), FromHelper, "deadline window"},
		{"auth without deadline", rawFrame(KindAuthExec, without(authF, tDeadline)...), FromHelper, "required tag 0x04"},
		{"auth of exit", rawFrame(KindAuthExec, replace(authF, tEvent, []byte{2, 0})...), FromHelper, "not allowed in kind"},
		{"client status", rawFrame(KindHello, replace(helloF, tClient, []byte{200})...), FromHelper, "unknown client status"},
		{"subscription bit 0", rawFrame(KindHello, replace(helloF, tSubscr, le64b(1))...), FromHelper, "subscription bits"},
		{"helper version", rawFrame(KindHello, replace(helloF, tHelperVer, []byte("1.0 beta"))...), FromHelper, "not allowed"},
		{"result 0", rawFrame(KindVerdict, replace(verdictF, tResult, []byte{0})...), FromAgent, "unknown result"},
		{"deny cached", rawFrame(KindVerdict, replace(verdictF, tCache, []byte{1})...), FromAgent, "never cached"},
	}
	for _, c := range cases {
		_, err := DecodeFrame(c.b, c.dir)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: error %v is not ErrProtocol", c.name, err)
		}
		if c.want != "" && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not mention %q", c.name, err, c.want)
		}
	}
}

// Content macOS allows must pass: an attacker must not hide a file by its
// name.
func TestESDecodeAcceptsOddNames(t *testing.T) {
	m := sampleMessages()["notify_unlink"]
	for _, p := range []string{"/tmp/new\nline", "/tmp/\xff\xfe-latin1", "/tmp/‮exe.txt", "/"} {
		m.File.Path = p
		b, err := EncodeFrame(m)
		if err != nil {
			t.Fatalf("%q: %v", p, err)
		}
		got, err := DecodeFrame(b, FromHelper)
		if err != nil || got.File.Path != p {
			t.Errorf("%q: %v", p, err)
		}
	}
}

func TestESEncodeRefusesInvalid(t *testing.T) {
	bad := []*Message{
		nil,
		{Kind: 99},
		{Kind: KindNotify, Seq: 1, Event: EvExec, Time: t0, Proc: sampleProc(1, "/a")}, // no target
		{Kind: KindNotify, Seq: 1, Event: EvUnlink, Time: t0, Proc: sampleProc(1, "/a"), File: &ESFile{}},
		{Kind: KindVerdict, Seq: 1, Verdict: &ESVerdict{Result: ResultDeny, Cache: true}},
		{Kind: KindMode, Seq: 0, Mode: &ESMode{}},
		{Kind: KindNotify, Seq: 1, Event: EvExit, Time: t0, Proc: &ESProcess{PID: 1, Path: "/a", StartTime: t0, CDHash: "ABC"}},
	}
	for i, m := range bad {
		if _, err := EncodeFrame(m); err == nil {
			t.Errorf("case %d: encoded", i)
		}
	}
	// Oversized argument list: refused, never truncated silently.
	m := sampleMessages()["notify_exec"]
	m.Args = []string{strings.Repeat("a", 0xfff0), strings.Repeat("b", 0xfff0)}
	if _, err := EncodeFrame(m); err == nil {
		t.Error("oversized frame encoded")
	}
}

func TestESReadFrameStream(t *testing.T) {
	var buf bytes.Buffer
	names := []string{"hello", "notify_exec", "notify_exit", "auth_exec"}
	for _, n := range names {
		b, _ := EncodeFrame(sampleMessages()[n])
		buf.Write(b)
	}
	for _, n := range names {
		m, err := ReadFrame(&buf, FromHelper)
		if err != nil || !reflect.DeepEqual(m, sampleMessages()[n]) {
			t.Fatalf("%s: %v", n, err)
		}
	}
	if _, err := ReadFrame(&buf, FromHelper); err != io.EOF {
		t.Fatalf("clean end: %v", err)
	}
	// A header that claims a huge payload is refused before any allocation.
	h := rawFrame(KindNotify)
	binary.LittleEndian.PutUint32(h[8:12], 0xffffffff)
	if _, err := ReadFrame(bytes.NewReader(h), FromHelper); !errors.Is(err, ErrProtocol) {
		t.Fatalf("huge length: %v", err)
	}
	// Truncated header and payload.
	b, _ := EncodeFrame(sampleMessages()["notify_exit"])
	for _, n := range []int{5, HeaderSize + 3} {
		if _, err := ReadFrame(bytes.NewReader(b[:n]), FromHelper); !errors.Is(err, ErrProtocol) {
			t.Errorf("truncated at %d: %v", n, err)
		}
	}
}

// FuzzESDecodeFrame: the decoder never panics, and whatever it accepts
// re-encodes to the same bytes (the encoding is canonical), and ReadFrame
// agrees with DecodeFrame.
func FuzzESDecodeFrame(f *testing.F) {
	for _, name := range sampleNames() {
		m := sampleMessages()[name]
		b, err := EncodeFrame(m)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b, uint8(dirOf(m)))
	}
	f.Add([]byte("SQES\x01\x02\x00\x00\x00\x00\x00\x00"), uint8(FromHelper))
	f.Fuzz(func(t *testing.T, b []byte, d uint8) {
		dir := Direction(d%2 + 1)
		m, err := DecodeFrame(b, dir)
		if err != nil {
			if !errors.Is(err, ErrProtocol) {
				t.Fatalf("non-protocol error %v", err)
			}
			return
		}
		again, err := EncodeFrame(m)
		if err != nil {
			t.Fatalf("accepted frame does not re-encode: %v", err)
		}
		if !bytes.Equal(again, b) {
			t.Fatalf("not canonical:\n in %x\nout %x", b, again)
		}
		r, err := ReadFrame(bytes.NewReader(b), dir)
		if err != nil || !reflect.DeepEqual(r, m) {
			t.Fatalf("ReadFrame disagrees: %v", err)
		}
	})
}

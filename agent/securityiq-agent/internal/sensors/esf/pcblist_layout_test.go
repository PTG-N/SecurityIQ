package esf

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"strings"
	"testing"
	"unsafe"
)

// The types below mirror, field by field, the structures of XNU
// bsd/netinet/in_pcb.h (struct xinpgen, struct xinpcb_n),
// bsd/sys/socketvar.h (struct xsocket_n, xsockbuf_n, xsockstat_n) and
// bsd/netinet/tcp_var.h (struct xtcpcb_n). All are declared under
// "#pragma pack(4)": a u_int64_t is 4-byte aligned. Go aligns uint64 to 8,
// so each u_int64_t is written as [2]uint32, which has the C size and the
// pack(4) alignment. None of the structures holds a pointer or a long, so
// the layout does not depend on GOARCH: one mirror covers darwin/amd64 and
// darwin/arm64.

type u64p4 [2]uint32 // u_int64_t under pack(4)

type cXinpgen struct {
	Len, Count uint32
	Gen, Sogen u64p4
}

type cXinpcbN struct {
	Len, Kind    uint32
	Inpp         u64p4
	Fport, Lport uint16 // network byte order
	Ppcb         u64p4
	Gencnt       u64p4
	Flags        int32
	Flow         uint32
	Vflag        uint8
	TTL          uint8
	IPProto      uint8
	Faddr        [4]uint32 // union { in_addr_4in6; in6_addr }: 16 bytes, 4-aligned
	Laddr        [4]uint32
	Depend4      struct{ Tos uint8 }
	Depend6      struct {
		Hlim    uint8
		Cksum   int32
		Ifindex uint16
		Hops    int16
	}
	Flowhash uint32
	Flags2   uint32
}

type cXsocketN struct {
	Len, Kind                    uint32
	So                           u64p4
	Type                         int16
	Options                      uint32
	Linger, State                int16
	Pcb                          u64p4
	Protocol, Family             int32
	Qlen, Incqlen, Qlimit, Timeo int16
	Error                        uint16
	Pgid                         int32
	Oobmark                      uint32
	UID                          uint32
	LastPID, EPID                int32
	Gencnt                       u64p4
	Flags, Flags1                uint32
	Usecount, Retaincnt          int32
	FilterFlags                  uint32
}

type cXsockbufN struct {
	Len, Kind               uint32
	Cc, Hiwat, Mbcnt, Mbmax uint32
	Lowat                   int32
	SbFlags, SbTimeo        int16
}

type cXsockstatN struct {
	Len, Kind uint32
	Stats     [4][4]u64p4 // data_stats xst_tc_stats[SO_TC_STATS_MAX]
}

// cXtcpcbN mirrors xtcpcb_n up to t_state; the remaining 41 32-bit members
// (t_flags .. snd_ssthresh_prev; the four chars after t_softerror plus the
// two u_chars and padding make one more word) bring it to 204 bytes.
type cXtcpcbN struct {
	Len, Kind uint32
	Segq      u64p4
	Dupacks   int32
	Timer     [4]int32 // TCPT_NTIMERS_EXT
	State     int32
	Rest      [41]uint32
}

func TestPcblistOffsetsMatchCLayout(t *testing.T) {
	var g cXinpgen
	var i cXinpcbN
	var s cXsocketN
	var tc cXtcpcbN
	sizes := []struct {
		name      string
		got, want uintptr
	}{
		{"xinpgen", unsafe.Sizeof(g), xinpgenSize},
		{"xinpcb_n", unsafe.Sizeof(i), xinpcbNSize},
		{"xsocket_n", unsafe.Sizeof(s), xsocketNSize},
		{"xsockbuf_n", unsafe.Sizeof(cXsockbufN{}), 32},
		{"xsockstat_n", unsafe.Sizeof(cXsockstatN{}), 136},
		{"xtcpcb_n", unsafe.Sizeof(tc), 204},
	}
	for _, c := range sizes {
		if c.got != c.want {
			t.Errorf("sizeof(%s) = %d, want %d", c.name, c.got, c.want)
		}
	}
	offs := []struct {
		name string
		got  uintptr
		want int
	}{
		{"inp_fport", unsafe.Offsetof(i.Fport), offInpFport},
		{"inp_lport", unsafe.Offsetof(i.Lport), offInpLport},
		{"inp_gencnt", unsafe.Offsetof(i.Gencnt), offInpGencnt},
		{"inp_vflag", unsafe.Offsetof(i.Vflag), offInpVflag},
		{"inp_dependfaddr", unsafe.Offsetof(i.Faddr), offInpFaddr},
		{"inp_dependladdr", unsafe.Offsetof(i.Laddr), offInpLaddr},
		{"so_uid", unsafe.Offsetof(s.UID), offSoUID},
		{"so_last_pid", unsafe.Offsetof(s.LastPID), offSoLastPID},
		{"so_e_pid", unsafe.Offsetof(s.EPID), offSoEPID},
		{"t_state", unsafe.Offsetof(tc.State), offTState},
	}
	for _, c := range offs {
		if int(c.got) != c.want {
			t.Errorf("%s at %d, constant says %d", c.name, c.got, c.want)
		}
	}
	if xtcpcbNMinLen != offTState+4 {
		t.Errorf("xtcpcbNMinLen %d does not end at t_state", xtcpcbNMinLen)
	}
}

// fixtureSock describes one socket for the stream builder.
type fixtureSock struct {
	vflag          uint8
	local, remote  string // netip.AddrPort
	state          int32  // TCP only
	pid, epid, uid int32
	gen            uint64
}

func structBytes[T any](v *T) []byte {
	return append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(v)), unsafe.Sizeof(*v))...)
}

func pad8(b []byte) []byte {
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	return b
}

func addrWords(a netip.Addr, v4 bool) [4]uint32 {
	var raw [16]byte
	if v4 {
		a4 := a.As4()
		copy(raw[12:], a4[:]) // in_addr_4in6: three pad words, then the address
	} else {
		raw = a.As16()
	}
	var w [4]uint32
	for k := range w {
		w[k] = binary.LittleEndian.Uint32(raw[4*k:]) // little-endian host, as on both Mac arches
	}
	return w
}

func split64(v uint64) u64p4 { return u64p4{uint32(v), uint32(v >> 32)} }

func htons(p uint16) uint16 { return p>>8 | p<<8 }

// buildPcblist lays out a pcblist_n stream the way get_pcblist_n() does.
func buildPcblist(proto string, socks []fixtureSock) []byte {
	hdr := cXinpgen{Len: xinpgenSize, Count: uint32(len(socks)), Gen: split64(4242), Sogen: split64(9001)}
	out := structBytes(&hdr)
	for _, f := range socks {
		l, r := netip.MustParseAddrPort(f.local), netip.MustParseAddrPort(f.remote)
		v4 := f.vflag == inpIPv4
		in := cXinpcbN{Len: xinpcbNSize, Kind: xsoInpcb, Inpp: split64(0xfeed),
			Fport: htons(r.Port()), Lport: htons(l.Port()), Gencnt: split64(f.gen),
			Vflag: f.vflag, TTL: 64, Faddr: addrWords(r.Addr(), v4), Laddr: addrWords(l.Addr(), v4)}
		in.Flowhash, in.Flags2 = 0xdeadbeef, 0xffffffff // noise next to parsed fields
		so := cXsocketN{Len: xsocketNSize, Kind: xsoSocket, So: split64(0xabc), Type: 1,
			UID: uint32(f.uid), LastPID: f.pid, EPID: f.epid, Gencnt: split64(77), Pgid: -1, Oobmark: 0xffffffff}
		rb := cXsockbufN{Len: 32, Kind: 0x002, Hiwat: 131072}
		sb := cXsockbufN{Len: 32, Kind: 0x004, Hiwat: 131072}
		st := cXsockstatN{Len: 136, Kind: 0x008}
		out = append(out, pad8(structBytes(&in))...)
		out = append(out, pad8(structBytes(&so))...)
		out = append(out, pad8(structBytes(&rb))...)
		out = append(out, pad8(structBytes(&sb))...)
		out = append(out, pad8(structBytes(&st))...)
		if proto == "tcp" {
			tc := cXtcpcbN{Len: 204, Kind: xsoTcpcb, State: f.state, Dupacks: 3}
			for k := range tc.Rest {
				tc.Rest[k] = 0x11111111
			}
			out = append(out, pad8(structBytes(&tc))...)
		}
	}
	return append(out, structBytes(&hdr)...) // trailer
}

// The fixtures: what a Mac of each architecture could plausibly list. The
// byte layout is the same on both (see above); the contents differ so
// together they cover IPv4, IPv6, dual-stack, user-space (Skywalk) flows,
// delegated sockets and every TCP state the tracker treats differently.
var pcblistFixtures = map[string][]fixtureSock{
	"tcp_amd64": {
		{vflag: inpIPv4, local: "0.0.0.0:22", remote: "0.0.0.0:0", state: TCPListen, pid: 1, uid: 0, gen: 101},
		{vflag: inpIPv4, local: "192.168.1.10:51000", remote: "17.253.144.10:443", state: TCPEstablished, pid: 812, epid: 812, uid: 501, gen: 102},
		{vflag: inpIPv4 | inpIPv6, local: "[::]:8080", remote: "[::]:0", state: TCPListen, pid: 900, uid: 501, gen: 103},
		{vflag: inpIPv6, local: "[2001:db8::5]:52000", remote: "[2606:4700::1111]:443", state: TCPTimeWait, pid: 812, uid: 501, gen: 104},
		{vflag: inpIPv4, local: "127.0.0.1:5000", remote: "127.0.0.1:6000", state: TCPEstablished, pid: 900, uid: 501, gen: 105},
	},
	"tcp_arm64": {
		{vflag: inpIPv4, local: "0.0.0.0:22", remote: "0.0.0.0:0", state: TCPListen, pid: 1, uid: 0, gen: 201},
		{vflag: inpIPv4, local: "192.168.1.20:22", remote: "192.168.1.50:61000", state: TCPEstablished, pid: 1300, uid: 0, gen: 202},
		{vflag: inpIPv4, local: "10.0.0.2:50001", remote: "10.0.0.9:8443", state: TCPSynSent, pid: 1400, uid: 501, gen: 203},
		{vflag: inpIPv4, local: "192.168.1.20:60000", remote: "142.250.0.1:443", state: TCPEstablished, pid: 300, epid: 1500, uid: 501, gen: 0},
		{vflag: inpIPv4, local: "192.168.1.20:60001", remote: "142.250.0.1:443", state: TCPClosed, pid: 1500, uid: 501, gen: 204},
	},
	"udp_amd64": {
		{vflag: inpIPv4, local: "0.0.0.0:5353", remote: "0.0.0.0:0", pid: 200, uid: 65, gen: 301},
		{vflag: inpIPv4, local: "192.168.1.10:60001", remote: "8.8.8.8:53", pid: 812, uid: 501, gen: 302},
	},
	"udp_arm64": {
		{vflag: inpIPv6, local: "[::]:123", remote: "[::]:0", pid: 250, uid: 266, gen: 401},
		{vflag: inpIPv4, local: "0.0.0.0:0", remote: "0.0.0.0:0", pid: 260, uid: 501, gen: 402},
	},
}

func fixturePath(name string) string { return "testdata/pcblist_" + name + ".hex" }

func readHexFixture(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(strings.Join(strings.Fields(string(raw)), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeHexFixture(t *testing.T, path string, b []byte) {
	t.Helper()
	var sb strings.Builder
	for i := 0; i < len(b); i += 32 {
		end := min(i+32, len(b))
		sb.WriteString(hex.EncodeToString(b[i:end]))
		sb.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestWritePcblistFixtures regenerates the fixtures:
// ESF_UPDATE_FIXTURE=1 go test -run WritePcblist
func TestWritePcblistFixtures(t *testing.T) {
	if os.Getenv("ESF_UPDATE_FIXTURE") == "" {
		t.Skip("set ESF_UPDATE_FIXTURE=1 to regenerate testdata/pcblist_*.hex")
	}
	for name, socks := range pcblistFixtures {
		writeHexFixture(t, fixturePath(name), buildPcblist(strings.SplitN(name, "_", 2)[0], socks))
	}
}

// The committed fixtures must equal what the header mirror produces, and
// must parse back to the sockets they were built from.
func TestParsePcblistFixtures(t *testing.T) {
	for name, socks := range pcblistFixtures {
		t.Run(name, func(t *testing.T) {
			proto := strings.SplitN(name, "_", 2)[0]
			b := readHexFixture(t, fixturePath(name))
			if !bytes.Equal(b, buildPcblist(proto, socks)) {
				t.Fatal("fixture differs from the header mirror; regenerate it on purpose or fix the mirror")
			}
			got, err := ParsePcblistN(b, proto)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(socks) {
				t.Fatalf("got %d sockets, want %d", len(got), len(socks))
			}
			for k, f := range socks {
				g := got[k]
				wl, wr := netip.MustParseAddrPort(f.local), netip.MustParseAddrPort(f.remote)
				wantState := -1
				if proto == "tcp" {
					wantState = int(f.state)
				}
				if g.Proto != proto || g.Local != wl || g.Remote != wr || g.State != wantState ||
					g.PID != int64(f.pid) || g.EPID != int64(f.epid) || g.UID != int64(f.uid) || g.Gen != f.gen {
					t.Errorf("socket %d = %+v, want %+v", k, g, f)
				}
			}
		})
	}
}

func TestParsePcblistFamilies(t *testing.T) {
	got, err := ParsePcblistN(buildPcblist("tcp", pcblistFixtures["tcp_amd64"]), "tcp")
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Family != "ipv4" || got[2].Family != "ipv4+ipv6" || got[3].Family != "ipv6" {
		t.Errorf("families %q %q %q", got[0].Family, got[2].Family, got[3].Family)
	}
	if !got[0].Local.Addr().Is4() || !got[3].Local.Addr().Is6() {
		t.Errorf("address kinds: %v %v", got[0].Local, got[3].Local)
	}
}

func TestParsePcblistRejectsDrift(t *testing.T) {
	good := buildPcblist("udp", pcblistFixtures["udp_amd64"])

	// A grown xinpcb_n (a new macOS) is an error, not a misread.
	b := append([]byte(nil), good...)
	binary.LittleEndian.PutUint32(b[xinpgenSize:], xinpcbNSize+8)
	if _, err := ParsePcblistN(b, "udp"); err == nil || !strings.Contains(err.Error(), "xinpcb_n") {
		t.Errorf("grown xinpcb_n: %v", err)
	}
	// So is a different header.
	b = append([]byte(nil), good...)
	binary.LittleEndian.PutUint32(b, 32)
	if _, err := ParsePcblistN(b, "udp"); err == nil {
		t.Error("unknown xinpgen accepted")
	}
	// A truncated stream returns what was complete and an error.
	got, err := ParsePcblistN(good[:len(good)-xinpgenSize-400], "udp")
	if err == nil || len(got) != 1 {
		t.Errorf("truncated: %d sockets, err %v", len(got), err)
	}
	// TCP without xtcpcb_n never completes a socket.
	if got, _ := ParsePcblistN(good, "tcp"); len(got) != 0 {
		t.Errorf("tcp parse of a udp stream gave %d sockets", len(got))
	}
	if got, err := ParsePcblistN(nil, "tcp"); err != nil || got != nil {
		t.Errorf("empty: %v %v", got, err)
	}
	if _, err := ParsePcblistN(good, "icmp"); err == nil {
		t.Error("unknown protocol accepted")
	}
}

func FuzzParsePcblistN(f *testing.F) {
	f.Add(buildPcblist("tcp", pcblistFixtures["tcp_arm64"]))
	f.Add(buildPcblist("udp", pcblistFixtures["udp_arm64"]))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParsePcblistN(b, "tcp")
		_, _ = ParsePcblistN(b, "udp")
	})
}

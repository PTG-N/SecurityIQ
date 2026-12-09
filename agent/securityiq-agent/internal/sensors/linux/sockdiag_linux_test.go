//go:build linux

package linux

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// diagMsg builds one SOCK_DIAG_BY_FAMILY reply message as the kernel does.
func diagMsg(seq uint32, family, state uint8, src, dst netip.AddrPort, uid, inode uint32) []byte {
	ne := binary.NativeEndian
	b := make([]byte, nlmsgHdrLen+inetDiagMsgLen)
	ne.PutUint32(b[0:], uint32(len(b)))
	ne.PutUint16(b[4:], sockDiagByFamily)
	ne.PutUint16(b[6:], syscall.NLM_F_MULTI)
	ne.PutUint32(b[8:], seq)
	m := b[nlmsgHdrLen:]
	m[0], m[1] = family, state
	id := m[inetDiagSockID:]
	binary.BigEndian.PutUint16(id[0:], src.Port())
	binary.BigEndian.PutUint16(id[2:], dst.Port())
	s16, d16 := src.Addr().As16(), dst.Addr().As16()
	if family == syscall.AF_INET {
		s4, d4 := src.Addr().As4(), dst.Addr().As4()
		copy(id[4:], s4[:])
		copy(id[20:], d4[:])
	} else {
		copy(id[4:], s16[:])
		copy(id[20:], d16[:])
	}
	ne.PutUint32(m[64:], uid)
	ne.PutUint32(m[68:], inode)
	return b
}

func nlDone(seq uint32, typ uint16, errno int32) []byte {
	ne := binary.NativeEndian
	b := make([]byte, nlmsgHdrLen+4)
	ne.PutUint32(b[0:], uint32(len(b)))
	ne.PutUint16(b[4:], typ)
	ne.PutUint32(b[8:], seq)
	ne.PutUint32(b[nlmsgHdrLen:], uint32(errno))
	return b
}

func TestParseInetDiagFixture(t *testing.T) {
	var dg []byte
	dg = append(dg, diagMsg(7, syscall.AF_INET, tcpListen, netip.MustParseAddrPort("0.0.0.0:22"), netip.MustParseAddrPort("0.0.0.0:0"), 0, 1111)...)
	dg = append(dg, diagMsg(7, syscall.AF_INET, tcpEstablished, netip.MustParseAddrPort("10.0.2.15:50000"), netip.MustParseAddrPort("13.26.11.46:443"), 1000, 2222)...)
	dg = append(dg, diagMsg(6, syscall.AF_INET, tcpEstablished, netip.MustParseAddrPort("10.0.2.15:1"), netip.MustParseAddrPort("1.1.1.1:1"), 0, 9)...) // stale seq
	dg = append(dg, diagMsg(7, syscall.AF_INET6, tcpEstablished, netip.MustParseAddrPort("[2001:db8::5]:40000"), netip.MustParseAddrPort("[2001:db8::1]:8443"), 1000, 3333)...)
	dg = append(dg, diagMsg(7, syscall.AF_INET6, tcpListen, netip.MustParseAddrPort("[::ffff:127.0.0.1]:8080"), netip.MustParseAddrPort("[::]:0"), 0, 4444)...)
	got, done, err := parseInetDiag(dg, "tcp", 7, nil)
	if err != nil || done {
		t.Fatalf("done=%v err=%v", done, err)
	}
	if len(got) != 4 {
		t.Fatalf("got %d sockets: %+v", len(got), got)
	}
	if got[0].Local != netip.MustParseAddrPort("0.0.0.0:22") || got[0].State != tcpListen || got[0].Inode != 1111 || !got[0].listening() {
		t.Errorf("v4 listener %+v", got[0])
	}
	if got[1].Remote != netip.MustParseAddrPort("13.26.11.46:443") || got[1].UID != 1000 || got[1].Inode != 2222 {
		t.Errorf("v4 flow %+v", got[1])
	}
	if got[2].Local != netip.MustParseAddrPort("[2001:db8::5]:40000") || got[2].Remote != netip.MustParseAddrPort("[2001:db8::1]:8443") {
		t.Errorf("v6 flow %+v", got[2])
	}
	if got[3].Local != netip.MustParseAddrPort("127.0.0.1:8080") {
		t.Errorf("v4-mapped not unmapped: %+v", got[3])
	}

	if _, done, err := parseInetDiag(nlDone(7, syscall.NLMSG_DONE, 0), "tcp", 7, nil); !done || err != nil {
		t.Errorf("DONE: %v %v", done, err)
	}
	if _, _, err := parseInetDiag(nlDone(7, syscall.NLMSG_ERROR, -int32(syscall.ENOENT)), "udp", 7, nil); !errors.Is(err, errDiagUnsupported) {
		t.Errorf("ENOENT: %v", err)
	}
	if _, _, err := parseInetDiag(nlDone(7, syscall.NLMSG_ERROR, -int32(syscall.EPERM)), "udp", 7, nil); err == nil || errors.Is(err, errDiagUnsupported) {
		t.Errorf("EPERM: %v", err)
	}
	for i := range dg { // truncated input never panics
		parseInetDiag(dg[:i], "tcp", 7, nil)
	}
}

func TestInetDiagRequestLayout(t *testing.T) {
	b := inetDiagRequest(syscall.AF_INET6, syscall.IPPROTO_UDP, 9)
	ne := binary.NativeEndian
	if len(b) != 72 || ne.Uint32(b[0:]) != 72 || ne.Uint16(b[4:]) != sockDiagByFamily ||
		ne.Uint16(b[6:]) != syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP || ne.Uint32(b[8:]) != 9 {
		t.Fatalf("header % x", b[:16])
	}
	r := b[nlmsgHdrLen:]
	if r[0] != syscall.AF_INET6 || r[1] != syscall.IPPROTO_UDP || ne.Uint32(r[4:]) != 1<<1|1<<7 {
		t.Fatalf("request % x", r[:8])
	}
	// The socket id starts at offset 8 of inet_diag_req_v2: all zero but
	// the cookie, INET_DIAG_NOCOOKIE.
	for i := 8; i < 48; i++ {
		if r[i] != 0 {
			t.Fatalf("id byte %d = %d", i, r[i])
		}
	}
	if ne.Uint32(r[48:]) != ^uint32(0) || ne.Uint32(r[52:]) != ^uint32(0) {
		t.Fatalf("cookie % x", r[48:56])
	}
}

// TestSockDiagMatchesProcNet runs for real: every TCP listener in
// /proc/net is also in the inet_diag snapshot, v4 and v6.
func TestSockDiagMatchesProcNet(t *testing.T) {
	ln4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln4.Close()
	ln6, err6 := net.Listen("tcp6", "[::1]:0")
	if err6 == nil {
		defer ln6.Close()
	}
	u, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer u.Close()

	diag, fallbacks, err := ReadSocketsDiag()
	if err != nil {
		t.Fatal(err)
	}
	if len(fallbacks) == 4 {
		t.Skip("NETLINK_SOCK_DIAG not available here")
	}
	t.Logf("inet_diag: %d sockets, /proc/net fallback for %v", len(diag), fallbacks)
	proc, _ := ReadSockets()
	key := func(sk Socket) string { return sk.Proto + " " + sk.Local.String() + " " + sk.Remote.String() }
	have := map[string]Socket{}
	for _, sk := range diag {
		have[key(sk)] = sk
	}
	for _, sk := range proc {
		if sk.Proto == "tcp" && sk.State == tcpListen {
			if d, ok := have[key(sk)]; !ok || d.Inode != sk.Inode {
				t.Errorf("listener %s (inode %d) missing from inet_diag", key(sk), sk.Inode)
			}
		}
	}
	want := []string{"tcp " + ln4.Addr().String(), "udp " + u.LocalAddr().String()}
	if err6 == nil {
		want = append(want, "tcp "+ln6.Addr().String())
	}
	for _, w := range want {
		found := false
		for k := range have {
			if len(k) > len(w) && k[:len(w)+1] == w+" " {
				found = true
			}
		}
		if !found {
			t.Errorf("%s not in inet_diag snapshot", w)
		}
	}
}

// TestNetworkSensorSockDiagIPv6Flow runs for real over ::1.
func TestNetworkSensorSockDiagIPv6Flow(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback: ", err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			c.Read(make([]byte, 1))
		}
	}()
	rt := &moduletest.Runtime{}
	s := NewNetworkSensor(rt, "telemetry", NetworkConfig{IncludeLoopback: true})
	s.Poll()
	if s.Source() != sourceSockDiag {
		t.Skip("inet_diag not in use: ", s.Health().Detail)
	}
	c, err := net.Dial("tcp6", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	before := len(rt.Events())
	s.Poll()
	port := ln.Addr().(*net.TCPAddr).Port
	var out *events.Event
	for _, e := range rt.Events()[before:] {
		if e.Type == events.NetConnect && e.Network.Direction == "outbound" && e.Network.DstPort == port {
			e := e
			out = &e
		}
	}
	if out == nil {
		t.Fatalf("v6 connect not reported: %+v", rt.Events()[before:])
	}
	if out.Network.DstIP != "::1" || out.Process == nil || out.Process.PID != int64(os.Getpid()) || out.Raw["sensor"] != sourceSockDiag {
		t.Errorf("v6 connect %+v %+v %v", out.Network, out.Process, out.Raw)
	}
	if bad := rt.Invalid(); len(bad) > 0 {
		t.Fatal(bad)
	}
}

func TestSocketOwnersStopsWhenOverBudget(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	pids, _ := ListPIDs()
	if len(pids) < 40 {
		t.Skip("too few processes to exercise the budget check")
	}
	want := map[uint64]bool{1<<63 + 1: true} // never found: forces a full walk
	calls := 0
	_, complete := socketOwners(want, func() bool { calls++; return false })
	if complete || calls != 1 {
		t.Fatalf("walk did not stop on budget: complete=%v calls=%d", complete, calls)
	}
}

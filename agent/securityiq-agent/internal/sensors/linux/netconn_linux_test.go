//go:build linux

package linux

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module/moduletest"
)

const sampleTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0F02000A:C350 2E0B1A0D:01BB 01 00000000:00000000 02:000A7D2D 00000000  1000        0 67890 2 0000000000000000 20 4 30 10 -1
   2: garbage line
`

const sampleTCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 111 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF00000100007F:1F90 0000000000000000FFFF00000100007F:D431 01 00000000:00000000 00:00000000 00000000     0        0 222 1 0000000000000000 100 0 0 10 0
`

func TestParseProcNet(t *testing.T) {
	if !hostLittleEndian() {
		t.Skip("samples are little-endian")
	}
	got, err := parseProcNet(strings.NewReader(sampleTCP), "tcp")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d rows", len(got))
	}
	if got[0].Local != netip.MustParseAddrPort("127.0.0.1:22") || got[0].State != tcpListen || got[0].Inode != 12345 {
		t.Errorf("row0 %+v", got[0])
	}
	if got[1].Local != netip.MustParseAddrPort("10.0.2.15:50000") || got[1].Remote != netip.MustParseAddrPort("13.26.11.46:443") || got[1].UID != 1000 {
		t.Errorf("row1 %+v", got[1])
	}
	got6, err := parseProcNet(strings.NewReader(sampleTCP6), "tcp")
	if err != nil || len(got6) != 2 {
		t.Fatalf("v6 %v %d", err, len(got6))
	}
	if got6[0].Local != netip.MustParseAddrPort("[::1]:8080") {
		t.Errorf("v6 row0 %v", got6[0].Local)
	}
	if got6[1].Local != netip.MustParseAddrPort("127.0.0.1:8080") { // v4-mapped is unmapped
		t.Errorf("v6 row1 %v", got6[1].Local)
	}
}

func TestNetworkSensorSeesRealListenerAndConnection(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			buf := make([]byte, 1)
			c.Read(buf)
		}
	}()
	rt := &moduletest.Runtime{}
	s := NewNetworkSensor(rt, "telemetry", NetworkConfig{IncludeLoopback: true})
	s.Poll()
	port := ln.Addr().(*net.TCPAddr).Port
	var listen *events.Event
	for _, e := range rt.Events() {
		if e.Type == events.NetListen && e.Network.SrcPort == port {
			e := e
			listen = &e
		}
	}
	if listen == nil {
		t.Fatalf("listener on %d not reported", port)
	}
	if listen.Process == nil || listen.Process.PID != int64(os.Getpid()) {
		t.Errorf("listener not attributed to this process: %+v", listen.Process)
	}

	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	before := len(rt.Events())
	s.Poll()
	s.Poll() // an accepted socket still in the listen queue is reported on its second sighting
	var out, in bool
	for _, e := range rt.Events()[before:] {
		if e.Type != events.NetConnect {
			continue
		}
		if e.Network.Direction == "outbound" && e.Network.DstPort == port {
			out = true
		}
		if e.Network.Direction == "inbound" && e.Network.DstPort == port {
			in = true
		}
	}
	if !out || !in {
		t.Errorf("connection not seen both ways (out=%v in=%v): %+v", out, in, rt.Events()[before:])
	}
	// A second poll with nothing new reports nothing.
	// (Other programs on the machine may open sockets meanwhile: count only
	// this test's port.)
	ours := func() int {
		n := 0
		for _, e := range rt.Events() {
			if e.Network != nil && (e.Network.SrcPort == port || e.Network.DstPort == port) {
				n++
			}
		}
		return n
	}
	n := ours()
	s.Poll()
	if ours() != n {
		t.Errorf("duplicate events on unchanged sockets")
	}
	if bad := rt.Invalid(); len(bad) > 0 {
		t.Fatal(bad)
	}
}

func TestNetworkSensorSkipsLoopbackFlowsByDefault(t *testing.T) {
	s := NewNetworkSensor(&moduletest.Runtime{}, "telemetry", NetworkConfig{})
	flow := Socket{Proto: "tcp", State: tcpEstablished,
		Local: netip.MustParseAddrPort("127.0.0.1:5000"), Remote: netip.MustParseAddrPort("127.0.0.1:6000")}
	if s.interesting(flow) {
		t.Error("loopback flow should be skipped")
	}
	flow.Remote = netip.MustParseAddrPort("8.8.8.8:53")
	flow.Local = netip.MustParseAddrPort("10.0.0.2:5000")
	if !s.interesting(flow) {
		t.Error("external flow should be reported")
	}
}

package etw

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func table(rowSize int, rows ...[]byte) []byte {
	b := make([]byte, 4, 4+rowSize*len(rows))
	binary.LittleEndian.PutUint32(b, uint32(len(rows)))
	for _, r := range rows {
		if len(r) != rowSize {
			panic("row size")
		}
		b = append(b, r...)
	}
	return b
}

func le32(v uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, v); return b }

// port DWORD: network byte order in the low 16 bits.
func portDW(p uint16) []byte { return []byte{byte(p >> 8), byte(p), 0, 0} }

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestParseTCP4Listeners(t *testing.T) {
	listen := cat(le32(2), []byte{0, 0, 0, 0}, portDW(445), []byte{0, 0, 0, 0}, portDW(0), le32(4))
	estab := cat(le32(5), []byte{10, 0, 0, 5}, portDW(50000), []byte{1, 1, 1, 1}, portDW(443), le32(900))
	got, err := ParseTCP4Listeners(table(tcp4RowSize, listen, estab))
	if err != nil {
		t.Fatal(err)
	}
	want := Listener{Proto: "tcp", Addr: netip.MustParseAddr("0.0.0.0"), Port: 445, PID: 4}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("%+v", got)
	}
}

func TestParseTCP6AndUDP(t *testing.T) {
	a6 := netip.MustParseAddr("fe80::1").As16()
	row6 := cat(a6[:], le32(7), portDW(3389), make([]byte, 16), le32(0), portDW(0), le32(2), le32(1234))
	got, err := ParseTCP6Listeners(table(tcp6RowSize, row6))
	if err != nil || len(got) != 1 || got[0].Port != 3389 || got[0].PID != 1234 || got[0].Addr != netip.MustParseAddr("fe80::1") {
		t.Fatalf("%+v %v", got, err)
	}
	u4 := cat([]byte{127, 0, 0, 1}, portDW(53), le32(77))
	got, err = ParseUDP4(table(udp4RowSize, u4))
	if err != nil || len(got) != 1 || got[0] != (Listener{Proto: "udp", Addr: netip.MustParseAddr("127.0.0.1"), Port: 53, PID: 77}) {
		t.Fatalf("%+v %v", got, err)
	}
	var zero [16]byte
	u6 := cat(zero[:], le32(0), portDW(5353), le32(88))
	got, err = ParseUDP6(table(udp6RowSize, u6))
	if err != nil || len(got) != 1 || got[0].Port != 5353 || got[0].PID != 88 || got[0].Addr != netip.IPv6Unspecified() {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestParseTablesRejectTruncated(t *testing.T) {
	b := table(tcp4RowSize, make([]byte, tcp4RowSize))
	binary.LittleEndian.PutUint32(b, 5) // claims more rows than present
	if _, err := ParseTCP4Listeners(b); err == nil {
		t.Fatal("accepted")
	}
	for _, f := range []func([]byte) ([]Listener, error){ParseTCP4Listeners, ParseTCP6Listeners, ParseUDP4, ParseUDP6} {
		if _, err := f([]byte{1}); err == nil {
			t.Fatal("accepted short buffer")
		}
		if got, err := f(le32(0)); err != nil || len(got) != 0 {
			t.Fatalf("empty table: %v %v", got, err)
		}
	}
}

func TestListenerTracker(t *testing.T) {
	a := netip.MustParseAddr("0.0.0.0")
	base := Listener{"tcp", a, 445, 4}
	web := Listener{"tcp", a, 8080, 100}
	udpStable := Listener{"udp", a, 5000, 200}
	udpBlip := Listener{"udp", a, 61000, 300}
	var tr ListenerTracker
	if got := tr.Update([]Listener{base}); got != nil {
		t.Fatalf("baseline reported %v", got)
	}
	got := tr.Update([]Listener{base, web, udpStable, udpBlip})
	if len(got) != 1 || got[0] != web {
		t.Fatalf("poll 2: %v", got)
	}
	// udpBlip closed before the next poll: never reported.
	got = tr.Update([]Listener{base, web, udpStable})
	if len(got) != 1 || got[0] != udpStable {
		t.Fatalf("poll 3: %v", got)
	}
	if got = tr.Update([]Listener{base, web, udpStable}); len(got) != 0 {
		t.Fatalf("poll 4: %v", got)
	}
	// web restarts under a new PID: reported again.
	web2 := web
	web2.PID = 101
	if got = tr.Update([]Listener{base, web2, udpStable}); len(got) != 1 || got[0] != web2 {
		t.Fatalf("poll 5: %v", got)
	}
}

func TestSessionTracker(t *testing.T) {
	var tr SessionTracker
	console := WTSSession{ID: 1, Station: "Console", User: "alice", Domain: "CORP"}
	if on, off := tr.Update([]WTSSession{{ID: 0, Station: "Services"}, console}); on != nil || off != nil {
		t.Fatal("baseline reported")
	}
	rdp := WTSSession{ID: 3, Station: "RDP-Tcp#0", User: "bob", Domain: "CORP", Client: "10.1.2.3"}
	on, off := tr.Update([]WTSSession{console, rdp})
	if len(on) != 1 || on[0].Account() != `CORP\bob` || len(off) != 0 {
		t.Fatalf("%v %v", on, off)
	}
	// RDP disconnect: still signed in, no logoff. Case changes are not logons.
	disc := rdp
	disc.State, disc.Station, disc.User = 4, "", "BOB"
	if on, off = tr.Update([]WTSSession{console, disc}); len(on)+len(off) != 0 {
		t.Fatalf("disconnect: %v %v", on, off)
	}
	// alice signs out; carol signs in on the reused session id 1.
	carol := WTSSession{ID: 1, Station: "Console", User: "carol", Domain: "CORP"}
	on, off = tr.Update([]WTSSession{carol, disc})
	if len(on) != 1 || on[0].User != "carol" || len(off) != 1 || off[0].User != "alice" {
		t.Fatalf("%v %v", on, off)
	}
	// bob's session ends.
	on, off = tr.Update([]WTSSession{carol})
	if len(on) != 0 || len(off) != 1 || off[0].ID != 3 {
		t.Fatalf("%v %v", on, off)
	}
	if StateName(4) != "disconnected" || StateName(99) != "unknown" || (WTSSession{User: "x"}).Account() != "x" {
		t.Fatal("names")
	}
}

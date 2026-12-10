package telemetry

import (
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/sensors/etw"
)

func TestDedupWindowAndCounts(t *testing.T) {
	d := newDedup(time.Minute, 4)
	t0 := time.Unix(1_000_000, 0)
	if ok, n := d.allow("a", t0); !ok || n != 0 {
		t.Fatal("first not allowed")
	}
	for i := 1; i <= 5; i++ {
		if ok, _ := d.allow("a", t0.Add(time.Duration(i)*time.Second)); ok {
			t.Fatalf("repeat %d allowed", i)
		}
	}
	if ok, n := d.allow("a", t0.Add(61*time.Second)); !ok || n != 5 {
		t.Fatalf("after window: %v %d, want true 5", ok, n)
	}
	if d.Suppressed != 5 {
		t.Fatalf("suppressed %d", d.Suppressed)
	}
	// Bounded: live keys beyond max reset the table instead of growing.
	for i := 0; i < 10; i++ {
		d.allow(string(rune('b'+i)), t0.Add(62*time.Second))
		if d.len() > 4 {
			t.Fatalf("grew to %d", d.len())
		}
	}
	// A clock step backwards does not suppress forever.
	if ok, _ := d.allow("z", t0); !ok {
		t.Fatal("new key")
	}
	if ok, _ := d.allow("z", t0.Add(-time.Hour)); !ok {
		t.Fatal("backwards clock suppressed")
	}
}

func secEv(id, typ int, user, domain, sid, logonID, ip string) etw.SecEvent {
	return etw.SecEvent{EventID: id, LogonType: typ, User: user, Domain: domain, UserSID: sid, LogonID: logonID,
		IP: ip, Time: time.Date(2026, 12, 9, 21, 0, 0, 0, time.UTC)}
}

func finish(e events.Event) *events.Event {
	e.ID, e.DeviceID, e.Module = events.NewID(e.OccurredAt), "dev-1", Name
	if e.Severity == "" {
		e.Severity = events.SevInfo
	}
	return &e
}

func TestSecLogonMapping(t *testing.T) {
	m := newSecLogonMapper(true)
	now := time.Now()
	alice := "S-1-5-21-1-2-3-1104"

	// RDP logon, then its logoff.
	e, ok := m.Map(secEv(4624, 10, "alice", "CORP", alice, "0x9c41b2", "192.0.2.44"), now)
	if !ok || e.Type != events.Logon || e.User != `CORP\alice` || e.Network == nil || e.Network.SrcIP != "192.0.2.44" ||
		e.Raw["logon_type"] != "remote_interactive" || e.Raw["outcome"] != "success" {
		t.Fatalf("%v %+v", ok, e)
	}
	if err := finish(e).Validate(); err != nil {
		t.Fatal(err)
	}
	if e, ok = m.Map(secEv(4634, 10, "alice", "CORP", alice, "0x9c41b2", ""), now); !ok || e.Type != events.Logoff {
		t.Fatalf("logoff %v %+v", ok, e)
	}
	if err := finish(e).Validate(); err != nil {
		t.Fatal(err)
	}
	// A second 4634 for the same id (Windows sends one per linked token).
	if _, ok = m.Map(secEv(4634, 10, "alice", "CORP", alice, "0x9c41b2", ""), now); ok {
		t.Fatal("duplicate logoff")
	}

	// 4647 then 4634: one logoff.
	m.Map(secEv(4624, 2, "bob", "CORP", "S-1-5-21-1-2-3-1105", "0x1000", "127.0.0.1"), now)
	if e, ok = m.Map(secEv(4647, 0, "bob", "CORP", "S-1-5-21-1-2-3-1105", "0x1000", ""), now); !ok || e.Raw["initiated_by_user"] != true {
		t.Fatalf("4647 %v %+v", ok, e)
	}
	if _, ok = m.Map(secEv(4634, 2, "bob", "CORP", "S-1-5-21-1-2-3-1105", "0x1000", ""), now); ok {
		t.Fatal("4634 after 4647 reported")
	}

	// Noise is dropped.
	for _, n := range []etw.SecEvent{
		secEv(4624, 5, "svc_backup", "CORP", "S-1-5-21-1-2-3-2000", "0x2", ""), // service logon
		secEv(4624, 3, "SYSTEM", "NT AUTHORITY", "S-1-5-18", "0x3e7", ""),
		secEv(4624, 0, "SYSTEM", "NT AUTHORITY", "S-1-5-18", "0x3e7", ""),
		secEv(4624, 3, "NETWORK SERVICE", "NT AUTHORITY", "", "0x3e4", ""),
		secEv(4624, 3, "MSSQLSERVER", "NT SERVICE", "S-1-5-80-1-2-3-4-5", "0x6", ""),
		secEv(4624, 2, "DWM-1", "Window Manager", "S-1-5-90-0-1", "0x4", ""),
		secEv(4624, 2, "UMFD-0", "Font Driver Host", "S-1-5-96-0-0", "0x5", ""),
		secEv(4634, 3, "carol", "CORP", "S-1-5-21-1-2-3-1106", "0x77", ""), // logoff of an unreported logon
	} {
		if e, ok := m.Map(n, now); ok {
			t.Fatalf("noise reported: %+v -> %+v", n, e)
		}
	}

	// Loopback source is not a network peer.
	e, _ = m.Map(secEv(4624, 2, "dave", "CORP", "S-1-5-21-1-2-3-1107", "0x9", "::1"), now)
	if e.Network != nil {
		t.Fatalf("loopback as source: %+v", e.Network)
	}
}

// TestSecLogonDollarAccounts (SR2-05): accounts named "x$" are reported and
// classified, never dropped by their name; interactive and RDP logons by
// them are flagged; service identities are recognised by SID only.
func TestSecLogonDollarAccounts(t *testing.T) {
	m := newSecLogonMapper(true)
	now := time.Now()
	for i, lt := range []int{2, 3, 7, 10, 11} {
		e, why := m.MapWhy(secEv(4624, lt, "backdoor$", "CORP", "S-1-5-21-1-2-3-1337", "0x12"+string(rune('a'+i)), "10.9.9.9"), now)
		if why != "" {
			t.Fatalf("type %d by CORP\\backdoor$ dropped: %s", lt, why)
		}
		if e.Raw["account_class"] != accountMachine {
			t.Fatalf("type %d class %v", lt, e.Raw["account_class"])
		}
		if interactiveLogon(lt) != (e.Severity == events.SevMedium && e.Raw["anomaly"] == "machine_account_interactive_logon") {
			t.Fatalf("type %d severity %q anomaly %v", lt, e.Severity, e.Raw["anomaly"])
		}
		if err := finish(e).Validate(); err != nil {
			t.Fatal(err)
		}
	}
	// A real computer account's network logons: reported once per minute
	// per account and source (the noise control), class machine.
	n := 0
	for i := 0; i < 30; i++ {
		x := secEv(4624, 3, "WIN-VM01$", "CORP", "S-1-5-21-1-2-3-1000", "0x3", "10.0.0.5")
		x.Time = x.Time.Add(time.Duration(i) * time.Second)
		if _, ok := m.Map(x, now); ok {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("30 machine-account network logons -> %d events, want 1", n)
	}
	// A name that LOOKS like a service identity is not one without its SID.
	e, why := m.MapWhy(secEv(4624, 3, "SYSTEM", "CORP", "S-1-5-21-1-2-3-1400", "0x40", "10.9.9.9"), now)
	if why != "" || e.Raw["account_class"] != accountUser {
		t.Fatalf("CORP\\SYSTEM: %s %v", why, e.Raw["account_class"])
	}
	// Service SIDs are never dropped on interactive types (except DWM/UMFD).
	if _, why := m.MapWhy(secEv(4624, 10, "SYSTEM", "NT AUTHORITY", "S-1-5-18", "0x3e7", "10.9.9.9"), now); why != "" {
		t.Fatalf("RDP as SYSTEM dropped: %s", why)
	}
	// Logoff of a reported "$" logon is reported too.
	if _, ok := m.Map(secEv(4634, 2, "backdoor$", "CORP", "S-1-5-21-1-2-3-1337", "0x12a", ""), now); !ok {
		t.Fatal("logoff of a reported $ logon dropped")
	}
	// Failures carry the class as well.
	if e, ok := m.Map(secEv(4625, 3, "WIN-VM02$", "CORP", "S-1-0-0", "", "10.9.9.9"), now); !ok || e.Raw["account_class"] != accountMachine {
		t.Fatalf("failure %v %+v", ok, e.Raw)
	}
}

func TestSecLogonDedup(t *testing.T) {
	m := newSecLogonMapper(true)
	now := time.Now()
	base := secEv(4624, 3, "alice", "CORP", "S-1-5-21-1-2-3-1104", "", "10.0.0.8")
	reported := 0
	for i := 0; i < 50; i++ {
		x := base
		x.LogonID = "0x" + string(rune('a'+i%26))
		x.Time = base.Time.Add(time.Duration(i) * time.Second)
		if _, ok := m.Map(x, now); ok {
			reported++
		}
	}
	if reported != 1 {
		t.Fatalf("50 network logons in 50 s -> %d events, want 1", reported)
	}
	x := base
	x.Time = base.Time.Add(2 * time.Minute)
	e, ok := m.Map(x, now)
	if !ok || e.Raw["repeat_count"] != 49 {
		t.Fatalf("after window: %v %+v", ok, e.Raw)
	}

	// Failures: brute force collapses per minute with a count; a different
	// source is reported separately.
	f := secEv(4625, 3, "administrator", "WIN-VM01", "S-1-0-0", "", "198.51.100.7")
	f.Status, f.SubStatus = "0xc000006d", "0xc000006a"
	n := 0
	for i := 0; i < 100; i++ {
		y := f
		y.Time = f.Time.Add(time.Duration(i) * 100 * time.Millisecond)
		if e, ok := m.Map(y, now); ok {
			n++
			if e.Severity != events.SevLow || e.Raw["outcome"] != "failure" || e.Raw["failure_reason"] != "bad_password" {
				t.Fatalf("%+v", e)
			}
			if err := finish(e).Validate(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n != 2 { // the first failure, and the threshold summary
		t.Fatalf("100 failures -> %d events, want 2", n)
	}
	g := f
	g.IP = "198.51.100.8"
	if _, ok := m.Map(g, now); !ok {
		t.Fatal("second source suppressed")
	}
}

func TestSecLogonFailuresOnlyMode(t *testing.T) {
	m := newSecLogonMapper(false)
	now := time.Now()
	if _, ok := m.Map(secEv(4624, 2, "alice", "CORP", "S-1-5-21-1-2-3-1104", "0x1", ""), now); ok {
		t.Fatal("success reported in failures-only mode")
	}
	if _, ok := m.Map(secEv(4647, 2, "alice", "CORP", "S-1-5-21-1-2-3-1104", "0x1", ""), now); ok {
		t.Fatal("logoff reported in failures-only mode")
	}
	if _, ok := m.Map(secEv(4625, 2, "alice", "CORP", "S-1-0-0", "", ""), now); !ok {
		t.Fatal("failure dropped")
	}
}

func TestNetAndDNSDedupKeys(t *testing.T) {
	out := events.Event{Type: events.NetConnect, Process: &events.Process{PID: 42},
		Network: &events.Network{Direction: "outbound", SrcIP: "10.0.0.2", SrcPort: 50001, DstIP: "203.0.113.9", DstPort: 443}}
	out2 := out
	n2 := *out.Network
	n2.SrcPort = 50002 // a reconnect from a new ephemeral port
	out2.Network = &n2
	if netDedupKey(out) != netDedupKey(out2) {
		t.Fatal("ephemeral port splits the flow key")
	}
	in := events.Event{Type: events.NetConnect, Process: &events.Process{PID: 4},
		Network: &events.Network{Direction: "inbound", SrcIP: "198.51.100.7", SrcPort: 51000, DstIP: "10.0.0.2", DstPort: 445}}
	if k := netDedupKey(in); k != "4|in|198.51.100.7|445" {
		t.Fatalf("inbound key %q", k)
	}
	a := events.Event{Network: &events.Network{Domain: "Example.COM."}, Raw: map[string]interface{}{"query_type": uint64(1)}}
	b := events.Event{Network: &events.Network{Domain: "example.com"}, Raw: map[string]interface{}{"query_type": uint64(1)}}
	c := events.Event{Network: &events.Network{Domain: "example.com"}, Raw: map[string]interface{}{"query_type": uint64(28)}}
	if dnsDedupKey(7, a) != dnsDedupKey(7, b) || dnsDedupKey(7, b) == dnsDedupKey(7, c) || dnsDedupKey(7, b) == dnsDedupKey(8, b) {
		t.Fatal("dns keys")
	}
}

// TestSecLogonBruteForceCounted (SR2-06, the review's PoC): 5,000 failed
// logons in 50 seconds are reported as the first failure, a threshold
// summary within the window, and a window-closed summary from the flush;
// the counts add up to every failure.
func TestSecLogonBruteForceCounted(t *testing.T) {
	m := newSecLogonMapper(false)
	start := time.Date(2026, 12, 9, 21, 0, 0, 0, time.UTC)
	var got []events.Event
	for i := 0; i < 5000; i++ {
		at := start.Add(time.Duration(i) * 10 * time.Millisecond)
		e := etw.SecEvent{EventID: etw.SecLogonFailure, Time: at, User: "administrator", Domain: "CORP",
			LogonType: 3, IP: "10.9.9.9", Status: "0xc000006d", SubStatus: "0xc000006a"}
		if ev, ok := m.Map(e, at); ok {
			got = append(got, ev)
		}
	}
	if len(got) != 2 || got[1].Raw["dedup_summary"] != "threshold" || got[1].Raw["repeat_count"] != failThreshold {
		t.Fatalf("during the burst: %d events %+v", len(got), got)
	}
	// Nothing more until the window closes; then one summary.
	if f := m.Flush(start.Add(55 * time.Second)); len(f) != 0 {
		t.Fatalf("flushed early: %+v", f)
	}
	f := m.Flush(start.Add(61 * time.Second))
	if len(f) != 1 || f[0].Raw["dedup_summary"] != "window_closed" || f[0].Raw["outcome"] != "failure" ||
		f[0].Network == nil || f[0].Network.SrcIP != "10.9.9.9" || f[0].User != `CORP\administrator` {
		t.Fatalf("window summary %+v", f)
	}
	got = append(got, f...)
	total := len(got[:1])
	for _, e := range got {
		if n, ok := e.Raw["repeat_count"].(int); ok {
			total += n
		}
		if err := finish(e).Validate(); err != nil {
			t.Fatal(err)
		}
	}
	if total != 5000 {
		t.Fatalf("counted %d of 5000 failures", total)
	}
	// The window is forgotten after the flush: a new failure is new.
	if _, ok := m.Map(etw.SecEvent{EventID: etw.SecLogonFailure, Time: start.Add(2 * time.Minute), User: "administrator",
		Domain: "CORP", LogonType: 3, IP: "10.9.9.9", SubStatus: "0xc000006a"}, start); !ok {
		t.Fatal("failure after the flushed window suppressed")
	}
	if len(m.Flush(start.Add(5*time.Minute))) != 0 {
		t.Fatal("count reported twice")
	}
}

// TestSecLogonSprayStaysVisible: rotating the target account or the source
// gives one event per pair; a short burst below the threshold is still
// counted at the window's end.
func TestSecLogonSprayStaysVisible(t *testing.T) {
	m := newSecLogonMapper(false)
	start := time.Date(2026, 12, 9, 21, 0, 0, 0, time.UTC)
	n := 0
	for i := 0; i < 20; i++ {
		for _, src := range []string{"10.9.9.1", "10.9.9.2"} {
			e := etw.SecEvent{EventID: etw.SecLogonFailure, Time: start.Add(time.Duration(i) * time.Second),
				User: "user" + string(rune('a'+i)), Domain: "CORP", LogonType: 3, IP: src, SubStatus: "0xc000006a"}
			if _, ok := m.Map(e, start); ok {
				n++
			}
		}
	}
	if n != 40 {
		t.Fatalf("spray over 20 accounts x 2 sources -> %d events, want 40", n)
	}
	// 3 failures in 2 s, then silence: the 2 repeats come out of the flush.
	for i := 0; i < 3; i++ {
		e := etw.SecEvent{EventID: etw.SecLogonFailure, Time: start.Add(time.Duration(i) * time.Second),
			User: "bob", Domain: "CORP", LogonType: 10, IP: "198.51.100.9", SubStatus: "0xc000006a"}
		m.Map(e, start)
	}
	var bob []events.Event
	for _, e := range m.Flush(start.Add(2 * time.Minute)) {
		if e.User == `CORP\bob` {
			bob = append(bob, e)
		}
	}
	if len(bob) != 1 || bob[0].Raw["repeat_count"] != 2 {
		t.Fatalf("short burst summary %+v", bob)
	}
}

package esf

import (
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
)

func parsedFixture(t *testing.T, name string) []Socket {
	t.Helper()
	proto := strings.SplitN(name, "_", 2)[0]
	s, err := ParsePcblistN(readHexFixture(t, fixturePath(name)), proto)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func validate(t *testing.T, ev events.Event) {
	t.Helper()
	ev.ID, ev.DeviceID, ev.Hostname, ev.Module = events.NewID(time.Now()), "dev", "host", "telemetry"
	if err := ev.Validate(); err != nil {
		t.Errorf("%s: %v", ev.Type, err)
	}
}

func TestNetTrackerFixtures(t *testing.T) {
	var tr NetTracker
	obs := tr.Update(parsedFixture(t, "tcp_amd64"), parsedFixture(t, "udp_amd64"))
	// tcp_amd64: 22 listen, outbound 443, dual 8080 listen, v6 TIME_WAIT;
	// the loopback connection is dropped. udp_amd64: 5353 listen, 53 connect.
	want := []struct {
		listen  bool
		local   string
		inbound bool
	}{
		{true, "0.0.0.0:22", false},
		{false, "192.168.1.10:51000", false},
		{true, "[::]:8080", false},
		{false, "[2001:db8::5]:52000", false},
		{true, "0.0.0.0:5353", false},
		{false, "192.168.1.10:60001", false},
	}
	if len(obs) != len(want) {
		t.Fatalf("got %d observations: %+v", len(obs), obs)
	}
	for i, w := range want {
		o := obs[i]
		if o.Listen != w.listen || o.Local.String() != w.local || o.Inbound != w.inbound || !o.Snapshot {
			t.Errorf("obs %d = %+v, want %+v", i, o, w)
		}
	}
	// The same lists again: nothing new.
	if again := tr.Update(parsedFixture(t, "tcp_amd64"), parsedFixture(t, "udp_amd64")); len(again) != 0 {
		t.Errorf("repeat reported %d", len(again))
	}
}

func TestNetTrackerDiffAndDirection(t *testing.T) {
	var tr NetTracker
	tr.Update(nil, nil) // baseline: empty
	obs := tr.Update(parsedFixture(t, "tcp_arm64"), parsedFixture(t, "udp_arm64"))
	// tcp_arm64: 22 listen, inbound ssh, SYN_SENT attempt, userland flow;
	// the CLOSED socket is dropped. udp_arm64: [::]:123; the unbound socket is dropped.
	if len(obs) != 5 {
		t.Fatalf("got %d: %+v", len(obs), obs)
	}
	if obs[0].Snapshot {
		t.Error("post-baseline observation marked as snapshot")
	}
	if !obs[1].Inbound || obs[1].Remote.String() != "192.168.1.50:61000" {
		t.Errorf("ssh session not inbound: %+v", obs[1])
	}
	if obs[2].State != TCPSynSent || obs[2].Inbound {
		t.Errorf("attempt: %+v", obs[2])
	}
	if obs[3].Gen != 0 || obs[3].EPID != 1500 {
		t.Errorf("userland flow: %+v", obs[3])
	}
	// A socket that closed and a new one with the same ports but a new
	// generation is a new connection.
	tcp := parsedFixture(t, "tcp_arm64")
	tcp[2].Gen = 999
	obs = tr.Update(tcp, parsedFixture(t, "udp_arm64"))
	if len(obs) != 1 || obs[0].Gen != 999 {
		t.Errorf("reused ports: %+v", obs)
	}
	tr.IncludeLoopback = true
	if obs := tr.Update(parsedFixture(t, "tcp_amd64"), nil); len(obs) != 5 {
		t.Errorf("with loopback: %d", len(obs))
	}
}

func TestNetEventsShapeAndValidity(t *testing.T) {
	var tr NetTracker
	tr.Update(nil, nil)
	obs := tr.Update(parsedFixture(t, "tcp_arm64"), parsedFixture(t, "udp_arm64"))
	now := time.Date(2026, 12, 9, 22, 0, 0, 0, time.UTC)
	sshd := &ProcInfo{PID: 1300, PPID: 1, Name: "sshd-session", Exe: "/usr/libexec/sshd-session",
		Args: []string{"sshd-session:", "alice", "--password=hunter2"}}
	for i, o := range obs {
		var p *ProcInfo
		if o.PID == 1300 {
			p = sshd
		}
		ev := NetEvent(o, p, "alice", now)
		validate(t, ev)
		switch i {
		case 0:
			if ev.Type != events.NetListen || ev.Network.SrcPort != 22 || ev.Network.Direction != "inbound" || ev.Network.DstIP != "" {
				t.Errorf("listen: %+v", ev.Network)
			}
		case 1:
			n := ev.Network
			if ev.Type != events.NetConnect || n.Direction != "inbound" || n.SrcIP != "192.168.1.50" || n.DstPort != 22 {
				t.Errorf("inbound: %+v", n)
			}
			if ev.Process.Name != "sshd-session" || ev.Process.PPID != 1 || strings.Contains(ev.Process.CmdLine, "hunter2") {
				t.Errorf("process: %+v", ev.Process)
			}
			if ev.Raw["state"] != "ESTABLISHED" || ev.Raw["sensor"] != "pcblist_n" {
				t.Errorf("raw: %v", ev.Raw)
			}
		case 2:
			if ev.Network.Direction != "outbound" || ev.Network.DstPort != 8443 || ev.Raw["state"] != "SYN_SENT" {
				t.Errorf("attempt: %+v %v", ev.Network, ev.Raw)
			}
			if ev.Process == nil || ev.Process.PID != 1400 || ev.Process.Name != "" {
				t.Errorf("unknown process should carry the pid only: %+v", ev.Process)
			}
		case 3:
			if ev.Raw["stack"] != "userland" || ev.Raw["effective_pid"] != int64(1500) {
				t.Errorf("userland raw: %v", ev.Raw)
			}
		case 4:
			if ev.Type != events.NetListen || ev.Network.Protocol != "udp" || ev.Network.SrcIP != "::" {
				t.Errorf("udp listen: %+v", ev.Network)
			}
			if _, ok := ev.Raw["state"]; ok {
				t.Error("udp has a tcp state")
			}
		}
	}
}

func TestTCPStateName(t *testing.T) {
	if TCPStateName(TCPTimeWait) != "TIME_WAIT" || TCPStateName(-1) != "" || TCPStateName(42) != "STATE_42" {
		t.Error("state names")
	}
}

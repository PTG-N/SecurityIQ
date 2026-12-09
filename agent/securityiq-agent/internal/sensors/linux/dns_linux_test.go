//go:build linux

package linux

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// Replies as systemd-resolved 255 sends them to `resolvectl monitor`.
var resolvedFixture = []string{
	`{"parameters":{"ready":true},"continues":true}`,
	`{"parameters":{"state":"success","rcode":0,"question":[{"class":1,"type":1,"name":"example.com"}],` +
		`"collectedQuestions":[{"class":1,"type":1,"name":"example.com"}],"answer":[` +
		`{"rr":{"key":{"class":1,"type":5,"name":"example.com"},"name":"edge.example.net"},"raw":"AAA=","ifindex":2},` +
		`{"rr":{"key":{"class":1,"type":1,"name":"edge.example.net"},"address":[93,184,215,14]},"raw":"AAA=","ifindex":2}]},"continues":true}`,
	`{"parameters":{"state":"success","rcode":0,"question":[{"class":1,"type":28,"name":"v6.example.org."}],"answer":[` +
		`{"rr":{"key":{"class":1,"type":28,"name":"v6.example.org"},"address":[32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,1]},"raw":"AAA="}]},"continues":true}`,
	`{"parameters":{"state":"rcode-failure","rcode":3,"question":[{"class":1,"type":1,"name":"nx.invalid"}]},"continues":true}`,
	`{"parameters":{"state":"success","question":[]},"continues":true}`,
}

// fakeResolved serves the monitor protocol on a unix socket.
func fakeResolved(t *testing.T, replies []string, final string) (string, <-chan string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "io.systemd.Resolve.Monitor")
	ln, err := net.Listen("unix", p)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				req, err := bufio.NewReader(c).ReadString(0)
				if err != nil {
					return
				}
				got <- strings.TrimSuffix(req, "\x00")
				for _, r := range replies {
					c.Write(append([]byte(r), 0))
				}
				if final != "" {
					c.Write(append([]byte(final), 0))
					return
				}
				time.Sleep(time.Hour)
			}(c)
		}
	}()
	return p, got
}

func TestDNSSensorResolvedMonitor(t *testing.T) {
	sock, reqs := fakeResolved(t, resolvedFixture, "")
	rt := &moduletest.Runtime{}
	s := NewDNSSensor(rt, "telemetry", DNSConfig{SocketPath: sock})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	defer func() { cancel(); <-done }()

	if r := <-reqs; r != varlinkSubscribe {
		t.Fatalf("request %q", r)
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(rt.Events()) < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	evs := rt.Events()
	if len(evs) != 3 {
		t.Fatalf("want 3 dns events, got %d: %+v", len(evs), evs)
	}
	a := evs[0]
	if a.Type != events.DNSQuery || a.Network.Domain != "example.com" || a.Raw["query_type"] != "A" ||
		a.Raw["query_results"] != "93.184.215.14" || a.Raw["cnames"] != "edge.example.net" || a.Raw["query_status"] != "success" {
		t.Errorf("A query %+v %v", a.Network, a.Raw)
	}
	if v6 := evs[1]; v6.Network.Domain != "v6.example.org" || v6.Raw["query_type"] != "AAAA" || v6.Raw["query_results"] != "2001:db8::1" {
		t.Errorf("AAAA query %+v %v", v6.Network, v6.Raw)
	}
	if nx := evs[2]; nx.Raw["rcode"] != 3 || nx.Raw["query_status"] != "rcode-failure" {
		t.Errorf("NXDOMAIN %v", nx.Raw)
	}
	if h := s.Health(); h.State != module.Healthy || s.Mode() != "resolved-varlink" {
		t.Errorf("health %+v mode %q", h, s.Mode())
	}
	if bad := rt.Invalid(); len(bad) > 0 {
		t.Fatal(bad)
	}
}

func TestDNSSensorVarlinkErrorDegrades(t *testing.T) {
	sock, _ := fakeResolved(t, nil, `{"error":"org.varlink.service.PermissionDenied","parameters":{}}`)
	s := NewDNSSensor(&moduletest.Runtime{}, "telemetry", DNSConfig{SocketPath: sock, RetryInterval: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(3 * time.Second)
	for s.Health().State != module.Degraded && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if h := s.Health(); h.State != module.Degraded || !strings.Contains(h.Detail, "PermissionDenied") {
		t.Fatalf("%+v", h)
	}
}

func TestDNSSensorWithoutResolvedIsDisabled(t *testing.T) {
	s := NewDNSSensor(&moduletest.Runtime{}, "telemetry", DNSConfig{SocketPath: "/nonexistent/monitor", RetryInterval: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(3 * time.Second)
	for s.Health().State != module.Disabled && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if h := s.Health(); h.State != module.Disabled || !strings.Contains(h.Detail, "no packet capture") {
		t.Fatalf("%+v", h)
	}
}

func TestReadVarlinkRefusesOversized(t *testing.T) {
	big := strings.Repeat("x", maxVarlinkMsg+10) + "\x00"
	if _, err := readVarlink(bufio.NewReaderSize(strings.NewReader(big), 4096)); err == nil {
		t.Fatal("oversized message accepted")
	}
	m, err := readVarlink(bufio.NewReader(strings.NewReader("{}\x00rest")))
	if err != nil || string(m) != "{}" {
		t.Fatalf("%q %v", m, err)
	}
}

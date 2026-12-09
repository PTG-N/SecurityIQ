//go:build linux

package telemetry

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/sensors/etw"
)

type collected struct {
	mu  sync.Mutex
	evs []events.Event
}

func (c *collected) emit(e events.Event) {
	c.mu.Lock()
	c.evs = append(c.evs, e)
	c.mu.Unlock()
}

func (c *collected) find(match func(events.Event) bool) (events.Event, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.evs {
		if match(e) {
			return e, true
		}
	}
	return events.Event{}, false
}

func eventually(t *testing.T, what string, c *collected, match func(events.Event) bool) events.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if e, ok := c.find(match); ok {
			return e
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no %s event", what)
	return events.Event{}
}

func TestLinuxSensorRegisteredAndStreams(t *testing.T) {
	if platformSensor == nil {
		t.Fatal("linux sensor not registered")
	}
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.EventTypes = append(cfg.EventTypes, events.FileModify, events.NetListen, events.NetConnect, events.DNSQuery, events.Logon, events.Logoff)
	cfg.FIM.Paths = []string{dir, `C:\Windows\System32\drivers\etc`} // shared policy: Windows path ignored
	rt := &moduletest.Runtime{Dir: t.TempDir()}
	s, err := platformSensor(rt, cfg)
	if err != nil {
		t.Fatal(err)
	}
	feed, cancelFeed := etw.Processes.Subscribe(256)
	defer cancelFeed()

	c := &collected{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, c.emit) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("sensor did not stop within 10s")
		}
	}()
	time.Sleep(300 * time.Millisecond)

	cmd := exec.Command("sleep", "0.3")
	if err := cmd.Run(); err != nil {
		t.Skip(err)
	}
	pid := int64(cmd.Process.Pid)
	start := eventually(t, "process_start", c, func(e events.Event) bool {
		return e.Type == events.ProcessStart && e.Process.PID == pid
	})
	if start.Process.Name != "sleep" {
		t.Errorf("start %+v", start.Process)
	}
	eventually(t, "process_exit", c, func(e events.Event) bool {
		return e.Type == events.ProcessExit && e.Process.PID == pid
	})
	got := false
	for !got {
		select {
		case p := <-feed:
			got = p.PID == pid && p.Name == "sleep"
		case <-time.After(3 * time.Second):
			t.Fatal("process start not published to the shared feed")
		}
	}

	f := filepath.Join(dir, "watched.conf")
	os.WriteFile(f, []byte("x"), 0o600)
	eventually(t, "file_create", c, func(e events.Event) bool { return e.Type == events.FileCreate && e.File.Path == f })

	st := s.Status()
	if !strings.Contains(st.Mode, "netlink-proc") || !strings.Contains(st.Mode, "inotify") || !strings.Contains(st.Mode, "sock-diag") {
		t.Errorf("status %+v", st)
	}
	t.Logf("status: %+v", st)

	// Every event must pass validation once the module stamps it.
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.evs {
		if err := rt.Emit(e); err != nil {
			t.Errorf("invalid %s event: %v", e.Type, err)
		}
	}
}

func TestLinuxSensorSkipsUnwantedSources(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EventTypes = []events.Type{events.Logon}
	s, _ := platformSensor(&moduletest.Runtime{}, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	go s.Run(ctx, func(events.Event) {})
	time.Sleep(100 * time.Millisecond)
	st := s.Status()
	cancel()
	for _, other := range []string{"proc", "sock-diag", "inotify", "resolved"} {
		if strings.Contains(st.Mode, other) {
			t.Fatalf("mode %q: %s started for a logon-only policy", st.Mode, other)
		}
	}
}

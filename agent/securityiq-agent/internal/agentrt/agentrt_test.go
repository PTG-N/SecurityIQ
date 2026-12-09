package agentrt

import (
	"context"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

type named string

func (n named) Name() string                              { return string(n) }
func (named) Supported() error                            { return nil }
func (named) Start(context.Context, module.Runtime) error { return nil }
func (named) Stop(context.Context) error                  { return nil }
func (named) Health() module.Health                       { return module.Health{State: module.Healthy} }

func host(t *testing.T, capacity int) *Host {
	return &Host{
		DeviceID: "DEV-REAL", Hostname: "h", StateDir: t.TempDir(),
		Logger: log.New(io.Discard, "", 0), Pipeline: NewPipeline(capacity),
	}
}

func ev(typ events.Type) events.Event {
	return events.Event{Type: typ, Severity: events.SevInfo, OccurredAt: time.Now(),
		DeviceID: "DEV-SPOOFED", Module: "someone-else"}
}

func TestEmitStampsIdentityAndValidates(t *testing.T) {
	h := host(t, 10)
	rt := h.ForModule(named("telemetry"))
	if err := rt.Emit(ev(events.AgentHealth)); err != nil {
		t.Fatal(err)
	}
	got := h.Pipeline.Drain(10)
	if len(got) != 1 || got[0].Module != "telemetry" || got[0].DeviceID != "DEV-REAL" || got[0].ID == "" {
		t.Fatalf("event not stamped: %+v", got)
	}
	if err := rt.Emit(ev(events.ProcessStart)); err == nil { // missing process payload
		t.Fatal("invalid event accepted")
	}
	if d := h.Pipeline.TakeDropped(); d != 1 {
		t.Fatalf("dropped = %d, want 1 (the invalid event)", d)
	}
}

func TestEmitNeverBlocksWhenFull(t *testing.T) {
	h := host(t, 2)
	rt := h.ForModule(named("telemetry"))
	for i := 0; i < 5; i++ {
		_ = rt.Emit(ev(events.AgentHealth))
	}
	if h.Pipeline.Len() != 2 || h.Pipeline.TakeDropped() != 3 {
		t.Fatal("queue did not cap and count drops")
	}
}

func TestModuleStateDirsAreSeparate(t *testing.T) {
	h := host(t, 1)
	a := h.ForModule(named("a")).StateDir()
	b := h.ForModule(named("b")).StateDir()
	if a == b || filepath.Dir(a) != filepath.Dir(b) {
		t.Fatalf("state dirs %s %s", a, b)
	}
	st, err := os.Stat(a)
	if err != nil || !st.IsDir() {
		t.Fatalf("state dir missing: %v", err)
	}
	// Unix permission bits mean nothing on Windows, where the installer
	// restricts the state root with an ACL (SYSTEM + Administrators).
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode %v", st.Mode().Perm())
	}
}

func TestReplayStoreSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	r, err := OpenReplayStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if r.Seen("cmd-1") {
		t.Fatal("new id reported as seen")
	}
	if !r.Seen("cmd-1") {
		t.Fatal("repeat id not detected")
	}
	r.Close()
	r2, err := OpenReplayStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	if !r2.Seen("cmd-1") {
		t.Fatal("id forgotten after restart")
	}
	if !r2.Seen("bad id\nwith newline") {
		t.Fatal("id with separators must be refused")
	}
}

func TestReplayStorePrunesOldEntries(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().Add(-30 * 24 * time.Hour).Unix()
	if err := os.WriteFile(filepath.Join(dir, "executed-commands.log"),
		[]byte("garbage\n"+itoa(old)+" ancient\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := OpenReplayStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.Seen("ancient") {
		t.Fatal("expired id still blocking")
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestGovernorDeniesOverMemory(t *testing.T) {
	g := NewGovernor()
	g.Sample(time.Now())
	if !g.Allow() {
		t.Fatal("fresh governor should allow")
	}
	g.MemLimit = 1 // any real process exceeds one byte
	if g.Allow() {
		t.Fatal("governor ignored memory limit")
	}
}

func TestGovernorDeniesOverCPU(t *testing.T) {
	g := NewGovernor()
	g.CPULimit = 0.0000001
	start := time.Now()
	g.Sample(start)
	for time.Since(start) < 150*time.Millisecond { // burn CPU
	}
	g.Sample(time.Now())
	if g.Allow() {
		cpu, _ := g.Stats()
		t.Fatalf("governor allowed at %.3f%% CPU", cpu)
	}
}

func TestEmitRedactsSecrets(t *testing.T) {
	h := host(t, 10)
	rt := h.ForModule(named("telemetry"))
	e := ev(events.ProcessStart)
	e.Process = &events.Process{PID: 9, Name: "sh", CmdLine: "env SECURITYIQ_ENROLMENT_SECRET=abc dpkg -i x.deb"}
	e.Raw = map[string]interface{}{"CommandLine": "x --token=abc", "other": "token=abc"}
	if err := rt.Emit(e); err != nil {
		t.Fatal(err)
	}
	got := h.Pipeline.Drain(1)[0]
	if got.Process.CmdLine != "env SECURITYIQ_ENROLMENT_SECRET=[REDACTED] dpkg -i x.deb" || got.Raw["CommandLine"] != "x --token=[REDACTED]" {
		t.Fatalf("not redacted: %q %v", got.Process.CmdLine, got.Raw)
	}
}

func TestCompleteCommandStampsAndForwards(t *testing.T) {
	h := host(t, 1)
	var got []command.Result
	h.Complete = func(r command.Result) { got = append(got, r) }
	rt := h.ForModule(named("patch"))
	rt.CompleteCommand(command.Result{CommandID: "c1", Status: command.Succeeded})
	rt.CompleteCommand(command.Result{Status: command.Succeeded}) // no id: dropped
	if len(got) != 1 || got[0].Module != "patch" || got[0].FinishedAt.IsZero() {
		t.Fatalf("got %+v", got)
	}
}

func TestUploadArtefactFailsClosedAndForwards(t *testing.T) {
	h := host(t, 10)
	rt := h.ForModule(named("collect"))
	up, ok := rt.(module.ArtefactUploads)
	if !ok {
		t.Fatal("runtime does not offer module.ArtefactUploads")
	}
	if _, err := up.UploadArtefact(context.Background(), "c1", nil, 1, ""); err == nil {
		t.Fatal("upload succeeded with no Host.Uploads")
	}
	var got string
	h.Uploads = func(_ context.Context, id string, _ io.ReaderAt, size int64, sum string) (string, error) {
		got = id + "/" + strconv.FormatInt(size, 10) + "/" + sum
		return "ref", nil
	}
	ref, err := up.UploadArtefact(context.Background(), "c1", nil, 7, "ab")
	if err != nil || ref != "ref" || got != "c1/7/ab" {
		t.Fatalf("ref %q err %v got %q", ref, err, got)
	}
}

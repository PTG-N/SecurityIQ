package respond

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

type fakeResponder struct {
	mu        sync.Mutex
	procs     []ProcInfo
	killed    []int64
	isolated  []netip.Prefix
	released  int
	isoErr    error
	watchFeed chan ProcInfo
	listed    int // Processes calls
	watches   int // Watch calls
}

func (f *fakeResponder) Terminate(pid int64, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range f.procs {
		if p.PID == pid {
			if !strings.EqualFold(p.Name, name) {
				return errors.New("image name mismatch")
			}
			f.killed = append(f.killed, pid)
			return nil
		}
	}
	return errors.New("no such process")
}

func (f *fakeResponder) Processes() ([]ProcInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listed++
	return append([]ProcInfo(nil), f.procs...), nil
}

func (f *fakeResponder) Watch(ctx context.Context, fn func(ProcInfo)) error {
	f.mu.Lock()
	f.watches++
	f.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			return nil
		case p := <-f.watchFeed:
			f.mu.Lock()
			f.procs = append(f.procs, p)
			f.mu.Unlock()
			fn(p)
		}
	}
}

func (f *fakeResponder) Isolate(ctx context.Context, allow []netip.Prefix) error {
	if f.isoErr != nil {
		return f.isoErr
	}
	f.mu.Lock()
	f.isolated = allow
	f.mu.Unlock()
	return nil
}

func (f *fakeResponder) ReleaseIsolation(ctx context.Context) error {
	f.mu.Lock()
	f.released++
	f.mu.Unlock()
	return nil
}

func (f *fakeResponder) killedPIDs() []int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int64(nil), f.killed...)
}

func setup(t *testing.T, f *fakeResponder) (*Module, *moduletest.Runtime) {
	t.Helper()
	if f.watchFeed == nil {
		f.watchFeed = make(chan ProcInfo, 8)
	}
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	m := newWith(func(module.Runtime) (Responder, error) { return f, nil })
	m.selfPID = 999
	m.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host == "cp.example.com" {
			return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
		}
		return nil, errors.New("no such host")
	}
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Stop(context.Background()) })
	return m, rt
}

var seq int

func cmd(typ command.Type, params map[string]string) command.Command {
	seq++
	return command.Command{ID: "cmd-" + string(rune('a'+seq%26)) + time.Now().Format("150405.000000"),
		Type: typ, DeviceID: "DEV-TEST000000000000", Params: params, ApprovalRef: "gate-1"}
}

// checkEvents asserts every emitted event is valid and response_action
// events carry the command id.
func checkEvents(t *testing.T, rt *moduletest.Runtime) []events.Event {
	t.Helper()
	if inv := rt.Invalid(); len(inv) != 0 {
		t.Fatalf("invalid events emitted: %v", inv)
	}
	evs := rt.Events()
	for _, e := range evs {
		if err := e.Validate(); err != nil {
			t.Fatal(err)
		}
		if e.Type != events.ResponseAction || e.CommandID == "" || e.ResponseStatus == "" || e.Module != "respond" {
			t.Fatalf("bad event %+v", e)
		}
	}
	return evs
}

func lastEvent(t *testing.T, rt *moduletest.Runtime) events.Event {
	evs := checkEvents(t, rt)
	if len(evs) == 0 {
		t.Fatal("no events")
	}
	return evs[len(evs)-1]
}

func TestHandlesMatchCatalogue(t *testing.T) {
	m := newWith(nil)
	if m.Supported() == nil {
		t.Fatal("no responder must be unsupported")
	}
	reg := module.NewRegistry(nil)
	if err := reg.Register(m); err != nil {
		t.Fatal(err)
	}
	if len(m.Handles()) != 9 {
		t.Fatalf("handles %d commands", len(m.Handles()))
	}
}

func TestTerminate(t *testing.T) {
	f := &fakeResponder{procs: []ProcInfo{{PID: 100, Name: "evil.exe"}, {PID: 200, Name: "lsass.exe"}}}
	m, rt := setup(t, f)
	ctx := context.Background()

	c := cmd(command.TerminateProcess, map[string]string{"pid": "100", "processName": "EVIL.EXE"})
	if r := m.Execute(ctx, c); r.Status != command.Succeeded {
		t.Fatalf("result %+v", r)
	}
	if e := lastEvent(t, rt); e.ResponseStatus != events.RespBlocked || e.CommandID != c.ID || e.Process.PID != 100 {
		t.Fatalf("event %+v", e)
	}
	for _, tc := range []struct{ pid, name, why string }{
		{"200", "lsass.exe", "protected"},
		{"999", "agent.exe", "agent itself"},
		{"100", "other.exe", "mismatch"},
		{"4", "System", "kernel"},
	} {
		c := cmd(command.TerminateProcess, map[string]string{"pid": tc.pid, "processName": tc.name})
		r := m.Execute(ctx, c)
		if r.Status != command.Failed {
			t.Errorf("%s: status %s", tc.why, r.Status)
		}
		if e := lastEvent(t, rt); e.ResponseStatus != events.RespFailed || e.CommandID != c.ID {
			t.Errorf("%s: event %+v", tc.why, e)
		}
	}
	if k := f.killedPIDs(); len(k) != 1 || k[0] != 100 {
		t.Fatalf("killed %v", k)
	}
}

func TestCheckTerminate(t *testing.T) {
	ok := []struct {
		pid  int64
		name string
	}{{5, "notepad.exe"}, {1234, "powershell.exe"}}
	for _, c := range ok {
		if err := CheckTerminate(c.pid, c.name, 42); err != nil {
			t.Errorf("%v: %v", c, err)
		}
	}
	bad := []struct {
		pid  int64
		name string
	}{
		{0, "x.exe"}, {4, "System"}, {-1, "x.exe"}, {42, "agent.exe"}, {100, ""},
		{100, "csrss.exe"}, {100, "SMSS.EXE"}, {100, "wininit.exe"}, {100, "services.exe"},
		{100, "lsass.exe"}, {100, "winlogon.exe"}, {100, " svchost.exe "},
	}
	for _, c := range bad {
		if err := CheckTerminate(c.pid, c.name, 42); err == nil {
			t.Errorf("%v allowed", c)
		}
	}
}

// enableEnforcement turns on block-list enforcement (off by default until
// the architect decides on rule 7).
func enableEnforcement(t *testing.T, m *Module) {
	t.Helper()
	if err := m.ApplyPolicy(json.RawMessage(`{"enforce_blocklist":true}`)); err != nil {
		t.Fatal(err)
	}
}

func TestBlockProcessPersistsSweepsAndEnforces(t *testing.T) {
	f := &fakeResponder{procs: []ProcInfo{{PID: 100, Name: "Miner.exe"}, {PID: 101, Name: "word.exe"}}}
	m, rt := setup(t, f)
	enableEnforcement(t, m)
	ctx := context.Background()
	blk := cmd(command.BlockProcess, map[string]string{"processName": "miner.exe"})
	r := m.Execute(ctx, blk)
	if r.Status != command.Succeeded || r.Output["terminated"] != 1 {
		t.Fatalf("result %+v", r)
	}
	// New process seen by the watcher is killed and attributed to the BLOCK command.
	f.watchFeed <- ProcInfo{PID: 300, Name: "MINER.EXE"}
	f.watchFeed <- ProcInfo{PID: 301, Name: "fine.exe"}
	deadline := time.Now().Add(3 * time.Second)
	for len(f.killedPIDs()) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if k := f.killedPIDs(); len(k) != 2 || k[0] != 100 || k[1] != 300 {
		t.Fatalf("killed %v", k)
	}
	time.Sleep(20 * time.Millisecond)
	e := lastEvent(t, rt)
	if e.CommandID != blk.ID || e.Raw["trigger"] != "blocklist_enforcement" || e.ResponseStatus != events.RespBlocked {
		t.Fatalf("enforcement event %+v", e)
	}

	// Persistence: a new module on the same state dir sees the entry.
	bl, err := loadBlockList(rt.Dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if en, ok := bl.Match(blockName, "Miner.EXE"); !ok || en.CommandID != blk.ID {
		t.Fatalf("persisted entry %+v %v", en, ok)
	}

	// Idempotent block; then unblock and unblock again.
	if r := m.Execute(ctx, cmd(command.BlockProcess, map[string]string{"processName": "miner.exe"})); r.Status != command.Succeeded || r.Output["added"] != false {
		t.Fatalf("second block %+v", r)
	}
	if r := m.Execute(ctx, cmd(command.UnblockProcess, map[string]string{"processName": "MINER.exe"})); r.Status != command.Succeeded || r.Output["removed"] != true {
		t.Fatalf("unblock %+v", r)
	}
	if e := lastEvent(t, rt); e.ResponseStatus != events.RespAllowed {
		t.Fatalf("unblock event %+v", e)
	}
	if r := m.Execute(ctx, cmd(command.UnblockProcess, map[string]string{"processName": "miner.exe"})); r.Status != command.Succeeded || r.Output["removed"] != false {
		t.Fatalf("second unblock %+v", r)
	}
	bl, _ = loadBlockList(rt.Dir, nil)
	if n, _ := bl.Counts(); n != 0 {
		t.Fatal("unblock not persisted")
	}
	checkEvents(t, rt)
}

func TestBlockProtectedRefused(t *testing.T) {
	m, rt := setup(t, &fakeResponder{})
	for _, n := range []string{"lsass.exe", "SVCHOST.EXE", filepath.Base(os.Args[0])} {
		r := m.Execute(context.Background(), cmd(command.BlockProcess, map[string]string{"processName": n}))
		if r.Status != command.Failed {
			t.Errorf("%s: %+v", n, r)
		}
	}
	checkEvents(t, rt)
}

func TestBlockHashSweepAndEnforce(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.exe")
	good := filepath.Join(dir, "good.exe")
	_ = os.WriteFile(bad, []byte("malware"), 0o755)
	_ = os.WriteFile(good, []byte("fine"), 0o755)
	sum := sha256.Sum256([]byte("malware"))
	h := hex.EncodeToString(sum[:])
	f := &fakeResponder{procs: []ProcInfo{{PID: 10, Name: "bad.exe", Path: bad}, {PID: 11, Name: "good.exe", Path: good}}}
	m, rt := setup(t, f)
	enableEnforcement(t, m)
	r := m.Execute(context.Background(), cmd(command.BlockHash, map[string]string{"sha256": h}))
	if r.Status != command.Succeeded || r.Output["terminated"] != 1 {
		t.Fatalf("%+v", r)
	}
	// Renamed copy of the same binary is still caught by hash.
	renamed := filepath.Join(dir, "renamed.exe")
	_ = os.WriteFile(renamed, []byte("malware"), 0o755)
	f.watchFeed <- ProcInfo{PID: 12, Name: "renamed.exe", Path: renamed}
	deadline := time.Now().Add(3 * time.Second)
	for len(f.killedPIDs()) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if k := f.killedPIDs(); len(k) != 2 || k[1] != 12 {
		t.Fatalf("killed %v", k)
	}
	time.Sleep(20 * time.Millisecond)
	if e := lastEvent(t, rt); e.Process.SHA256 != h || e.Raw["blocklist_match"] != "sha256" {
		t.Fatalf("event %+v", e)
	}
	if r := m.Execute(context.Background(), cmd(command.UnblockHash, map[string]string{"sha256": h})); r.Status != command.Succeeded {
		t.Fatalf("%+v", r)
	}
	checkEvents(t, rt)
}

func TestEnforcementDisabledByPolicy(t *testing.T) {
	f := &fakeResponder{procs: []ProcInfo{{PID: 100, Name: "x.exe"}}}
	m, _ := setup(t, f)
	if err := m.ApplyPolicy(json.RawMessage(`{"enforce_blocklist":false}`)); err != nil {
		t.Fatal(err)
	}
	r := m.Execute(context.Background(), cmd(command.BlockProcess, map[string]string{"processName": "x.exe"}))
	if r.Status != command.Succeeded || r.Output["terminated"] != 0 {
		t.Fatalf("%+v", r)
	}
	if len(f.killedPIDs()) != 0 {
		t.Fatal("killed with enforcement disabled")
	}
}

// TestEnforcementOffByDefaultIsInert checks the default (no respond policy):
// no process watch is ever started, BLOCK_* does not even list processes,
// enforce() is a no-op for a matching process, and toggling the policy on
// and off again stops the watch.
func TestEnforcementOffByDefaultIsInert(t *testing.T) {
	sum := sha256.Sum256([]byte("x"))
	h := hex.EncodeToString(sum[:])
	f := &fakeResponder{procs: []ProcInfo{{PID: 100, Name: "x.exe"}}}
	m, rt := setup(t, f)
	if m.cfg.EnforceBlocklist {
		t.Fatal("enforcement on by default")
	}
	for _, c := range []command.Command{
		cmd(command.BlockProcess, map[string]string{"processName": "x.exe"}),
		cmd(command.BlockHash, map[string]string{"sha256": h}),
	} {
		r := m.Execute(context.Background(), c)
		if r.Status != command.Succeeded || r.Output["terminated"] != 0 || !strings.Contains(r.Detail, "enforcement is disabled") {
			t.Fatalf("%+v", r)
		}
	}
	m.enforce(ProcInfo{PID: 100, Name: "x.exe"})
	time.Sleep(50 * time.Millisecond)
	f.mu.Lock()
	listed, watches := f.listed, f.watches
	f.mu.Unlock()
	if listed != 0 || watches != 0 || len(f.killedPIDs()) != 0 {
		t.Fatalf("not inert: listed=%d watches=%d killed=%v", listed, watches, f.killedPIDs())
	}
	if m.watch != nil {
		t.Fatal("watcher running")
	}
	if h := m.Health(); h.State != module.Healthy || !strings.Contains(h.Detail, "disabled") {
		t.Fatalf("%+v", h)
	}
	for _, e := range checkEvents(t, rt) {
		if e.Raw["trigger"] == "blocklist_enforcement" {
			t.Fatal("enforcement event while disabled")
		}
	}
	// On, then off again: the watch stops and nothing is killed afterwards.
	enableEnforcement(t, m)
	deadline := time.Now().Add(2 * time.Second)
	for {
		f.mu.Lock()
		w := f.watches
		f.mu.Unlock()
		if w == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("watch not started when enabled")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := m.ApplyPolicy(json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	running := m.watch != nil
	m.mu.Unlock()
	if running {
		t.Fatal("watch still running after enforcement was turned off")
	}
	if len(f.killedPIDs()) != 0 {
		t.Fatal("killed")
	}
}

func TestCorruptBlockListRefusesBlockCommands(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "blocklist.json"), []byte("{not json"), 0o600)
	rt := &moduletest.Runtime{Dir: dir, Module: Name}
	m := newWith(func(module.Runtime) (Responder, error) { return &fakeResponder{watchFeed: make(chan ProcInfo)}, nil })
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	if m.Health().State != module.Degraded {
		t.Fatal("corrupt block list must degrade health")
	}
	r := m.Execute(context.Background(), cmd(command.BlockProcess, map[string]string{"processName": "x.exe"}))
	if r.Status != command.Failed {
		t.Fatalf("%+v", r)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "blocklist.json"))
	if string(b) != "{not json" {
		t.Fatal("corrupt block list was overwritten")
	}
	checkEvents(t, rt)
}

func TestQuarantineRestoreRoundTrip(t *testing.T) {
	m, rt := setup(t, &fakeResponder{})
	ctx := context.Background()
	dir := t.TempDir()
	p := filepath.Join(dir, "sub", "payload.dll")
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	content := []byte("MZ evil payload")
	if err := os.WriteFile(p, content, 0o640); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	h := hex.EncodeToString(sum[:])

	// Wrong expected hash: refused, file untouched.
	wrong := strings.Repeat("0", 64)
	if r := m.Execute(ctx, cmd(command.QuarantineFile, map[string]string{"path": p, "sha256": wrong})); r.Status != command.Failed {
		t.Fatalf("%+v", r)
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != string(content) {
		t.Fatal("file not put back after hash mismatch")
	}

	qc := cmd(command.QuarantineFile, map[string]string{"path": p, "sha256": h})
	r := m.Execute(ctx, qc)
	if r.Status != command.Succeeded {
		t.Fatalf("%+v", r)
	}
	id := r.Output["quarantineId"].(string)
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("original still present")
	}
	e := lastEvent(t, rt)
	if e.ResponseStatus != events.RespQuarantined || e.File.SHA256 != h || e.File.Path != p || e.CommandID != qc.ID {
		t.Fatalf("event %+v", e)
	}
	// The id must be acceptable as RESTORE_FILE's catalog_id parameter.
	if !quarantineIDRe.MatchString(id) || !regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`).MatchString(id) {
		t.Fatalf("id %q", id)
	}
	bin := filepath.Join(rt.Dir, "quarantine", id+".bin")
	st, err := os.Stat(bin)
	if err != nil {
		t.Fatal(err)
	}
	// Mode bits only mean something on Unix; Windows uses a DACL instead
	// (TestQuarantineStoreDACL in responder_windows_test.go).
	if runtime.GOOS != "windows" && (st.Mode().Perm()&0o077 != 0 || st.Mode().Perm()&0o111 != 0) {
		t.Fatalf("stored file mode %v", st.Mode())
	}
	items, _ := m.store.List()
	if len(items) != 1 || items[0].OriginalPath != p || items[0].SHA256 != h || items[0].CommandID != qc.ID {
		t.Fatalf("items %+v", items)
	}

	// Refuse to overwrite on restore.
	_ = os.WriteFile(p, []byte("new file"), 0o644)
	if r := m.Execute(ctx, cmd(command.RestoreFile, map[string]string{"quarantineId": id})); r.Status != command.Failed {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(p); string(b) != "new file" {
		t.Fatal("restore overwrote an existing file")
	}
	_ = os.Remove(p)
	// The folder is renamed away and re-created (same path, new folder):
	// restore refuses, and never re-creates a missing folder (SR-03).
	sub := filepath.Dir(p)
	if err := os.Rename(sub, sub+".moved"); err != nil {
		t.Fatal(err)
	}
	if r := m.Execute(ctx, cmd(command.RestoreFile, map[string]string{"quarantineId": id})); r.Status != command.Failed {
		t.Fatalf("restore into a missing folder: %+v", r)
	}
	if _, err := os.Stat(sub); !os.IsNotExist(err) {
		t.Fatal("restore re-created the missing folder")
	}
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if r := m.Execute(ctx, cmd(command.RestoreFile, map[string]string{"quarantineId": id})); r.Status != command.Failed {
		t.Fatalf("restore into a replaced folder: %+v", r)
	}
	_ = os.Remove(sub)
	if err := os.Rename(sub+".moved", sub); err != nil {
		t.Fatal(err)
	}

	r = m.Execute(ctx, cmd(command.RestoreFile, map[string]string{"quarantineId": id}))
	if r.Status != command.Succeeded {
		t.Fatalf("%+v", r)
	}
	b, err := os.ReadFile(p)
	if err != nil || string(b) != string(content) {
		t.Fatal("content not restored")
	}
	if st, _ := os.Stat(p); runtime.GOOS != "windows" && st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", st.Mode())
	}
	if e := lastEvent(t, rt); e.ResponseStatus != events.RespAllowed || e.File.Path != p {
		t.Fatalf("event %+v", e)
	}
	// Second restore: unknown id.
	if r := m.Execute(ctx, cmd(command.RestoreFile, map[string]string{"quarantineId": id})); r.Status != command.Failed {
		t.Fatalf("%+v", r)
	}
	checkEvents(t, rt)
}

func TestQuarantineRefusals(t *testing.T) {
	m, rt := setup(t, &fakeResponder{})
	ctx := context.Background()
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	target := filepath.Join(dir, "target")
	_ = os.WriteFile(target, []byte("x"), 0o644)
	_ = os.Symlink(target, link)
	big := filepath.Join(dir, "big")
	_ = os.WriteFile(big, make([]byte, 2048), 0o644)
	inState := filepath.Join(rt.Dir, "blocklist.json")
	_ = os.WriteFile(inState, []byte("{}"), 0o600)
	if err := m.ApplyPolicy(json.RawMessage(`{"quarantine_max_bytes":1024}`)); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, link, big, inState, filepath.Join(dir, "missing")} {
		if r := m.Execute(ctx, cmd(command.QuarantineFile, map[string]string{"path": p})); r.Status != command.Failed {
			t.Errorf("%s: %+v", p, r)
		}
	}
	if _, err := os.Lstat(link); err != nil {
		t.Fatal("symlink was moved")
	}
	checkEvents(t, rt)
}

func TestRestoreRefusesTamperedFile(t *testing.T) {
	m, _ := setup(t, &fakeResponder{})
	p := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(p, []byte("orig"), 0o644)
	r := m.Execute(context.Background(), cmd(command.QuarantineFile, map[string]string{"path": p}))
	id := r.Output["quarantineId"].(string)
	_ = os.WriteFile(filepath.Join(m.store.dir, id+".bin"), []byte("evil"), 0o600)
	if r := m.Execute(context.Background(), cmd(command.RestoreFile, map[string]string{"quarantineId": id})); r.Status != command.Failed {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("tampered file restored")
	}
	for _, bad := range []string{"../etc", "q0", "Q0123456789abcdef01234567"} {
		if _, err := m.store.Restore(bad); err == nil {
			t.Errorf("restore %q accepted", bad)
		}
	}
}

func TestIsolateAndRelease(t *testing.T) {
	f := &fakeResponder{}
	m, rt := setup(t, f)
	ctx := context.Background()
	// No allow hosts: refused, responder untouched.
	if r := m.Execute(ctx, cmd(command.IsolateEndpoint, nil)); r.Status != command.Failed {
		t.Fatalf("%+v", r)
	}
	if f.isolated != nil {
		t.Fatal("isolated with empty allow list")
	}
	if err := m.ApplyPolicy(json.RawMessage(`{"allow_hosts":["cp.example.com","10.20.0.0/16","10.1.1.1","unknown.example.com"]}`)); err != nil {
		t.Fatal(err)
	}
	// One host fails to resolve: whole isolation refused.
	if r := m.Execute(ctx, cmd(command.IsolateEndpoint, nil)); r.Status != command.Failed || !strings.Contains(r.Detail, "unknown.example.com") {
		t.Fatalf("%+v", r)
	}
	if err := m.ApplyPolicy(json.RawMessage(`{"allow_hosts":["cp.example.com","10.20.0.0/16","10.1.1.1"]}`)); err != nil {
		t.Fatal(err)
	}
	ic := cmd(command.IsolateEndpoint, nil)
	if r := m.Execute(ctx, ic); r.Status != command.Succeeded {
		t.Fatalf("%+v", r)
	}
	if len(f.isolated) != 3 {
		t.Fatalf("allow %v", f.isolated)
	}
	if e := lastEvent(t, rt); e.ResponseStatus != events.RespIsolated || e.CommandID != ic.ID {
		t.Fatalf("%+v", e)
	}
	if r := m.Execute(ctx, cmd(command.ReleaseIsolation, nil)); r.Status != command.Succeeded || f.released != 1 {
		t.Fatalf("%+v", r)
	}
	f.isoErr = errors.New("netsh failed")
	if r := m.Execute(ctx, cmd(command.IsolateEndpoint, nil)); r.Status != command.Failed {
		t.Fatalf("%+v", r)
	}
	if e := lastEvent(t, rt); e.ResponseStatus != events.RespFailed {
		t.Fatalf("%+v", e)
	}
	checkEvents(t, rt)
}

func TestExecuteBeforeStart(t *testing.T) {
	m := newWith(func(module.Runtime) (Responder, error) { return &fakeResponder{}, nil })
	if r := m.Execute(context.Background(), cmd(command.ReleaseIsolation, nil)); r.Status != command.Failed {
		t.Fatalf("%+v", r)
	}
}

func TestParseConfig(t *testing.T) {
	c, err := ParseConfig(nil)
	if err != nil || c.EnforceBlocklist || len(c.AllowHosts) != 0 {
		t.Fatalf("%+v %v", c, err)
	}
	if c, err := ParseConfig(json.RawMessage(`{"enforce_blocklist":true}`)); err != nil || !c.EnforceBlocklist {
		t.Fatalf("%+v %v", c, err)
	}
	c, err = ParseConfig(json.RawMessage(`{"allow_hosts":["10.0.0.1","fd00::/8","securityiq.example.com"],"enforce_blocklist":false,"quarantine_max_bytes":10,"hash_max_bytes":20}`))
	if err != nil || c.EnforceBlocklist || c.QuarantineMaxBytes != 10 || c.HashMaxBytes != 20 || len(c.AllowHosts) != 3 {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []string{
		`{"allow_hosts":["0.0.0.0/0"]}`,
		`{"allow_hosts":["::/0"]}`,
		`{"allow_hosts":[""]}`,
		`{"allow_hosts":["a b"]}`,
		`{"allow_hosts":["host;rm -rf"]}`,
		`{"allow_hosts":["10.0.0.1:443"]}`,
		`{"allow_hosts":["-bad.example.com"]}`,
		`{"quarantine_max_bytes":0}`,
		`{"hash_max_bytes":-1}`,
		`{"enforce_blocklist":"yes"}`,
	} {
		if _, err := ParseConfig(json.RawMessage(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestResolveAllowHosts(t *testing.T) {
	look := func(ctx context.Context, h string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.1"), netip.MustParseAddr("2001:db8::1")}, nil
	}
	got, err := resolveAllowHosts(context.Background(), []string{"cp", "10.0.0.0/8", "10.1.2.3/8", "192.0.2.1"}, look)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.0/8", "192.0.2.1/32", "2001:db8::1/128"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}

func TestQuarantineRefusedWhenStoreCannotBeProtected(t *testing.T) {
	old := platformProtectStore
	platformProtectStore = func(string) error { return errors.New("access denied") }
	defer func() { platformProtectStore = old }()
	f := &fakeResponder{}
	m, _ := setup(t, f)
	p := filepath.Join(t.TempDir(), "evil.bin")
	_ = os.WriteFile(p, []byte("x"), 0o644)
	r := m.Execute(context.Background(), cmd(command.QuarantineFile, map[string]string{"path": p}))
	if r.Status != command.Failed || !strings.Contains(r.Detail, "quarantine store") {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("file moved although the store is unprotected")
	}
	if h := m.Health(); h.State != module.Degraded {
		t.Fatalf("%+v", h)
	}
}

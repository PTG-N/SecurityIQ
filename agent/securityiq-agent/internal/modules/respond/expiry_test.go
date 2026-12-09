package respond

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// fakeClock is an injectable now func for block expiry.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// setupClock is setup() with a fake clock and an optional pre-existing
// state directory.
func setupClock(t *testing.T, f *fakeResponder, clk *fakeClock, dir string) (*Module, *moduletest.Runtime) {
	t.Helper()
	if f.watchFeed == nil {
		f.watchFeed = make(chan ProcInfo, 8)
	}
	if dir == "" {
		dir = t.TempDir()
	}
	rt := &moduletest.Runtime{Dir: dir, Module: Name}
	m := newWith(func(module.Runtime) (Responder, error) { return f, nil })
	m.selfPID = 999
	m.now = clk.Now
	m.expiryTick = time.Hour // tests drive expireBlocks directly
	m.lookup = func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no dns") }
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Stop(context.Background()) })
	return m, rt
}

func expiryEvents(rt *moduletest.Runtime) []events.Event {
	var out []events.Event
	for _, e := range rt.Events() {
		if e.Raw["trigger"] == "block_expired" {
			out = append(out, e)
		}
	}
	return out
}

func TestBlockExpiresAtLiftsEntry(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_765_000_000, 0)}
	f := &fakeResponder{}
	m, rt := setupClock(t, f, clk, "")
	enableEnforcement(t, m)
	exp := clk.Now().Add(time.Minute).Unix()
	blk := cmd(command.BlockProcess, map[string]string{"processName": "miner.exe", "expiresAt": strconv.FormatInt(exp, 10)})
	r := m.Execute(context.Background(), blk)
	if r.Status != command.Succeeded || r.Output["expiresAt"] != time.Unix(exp, 0).UTC().Format(time.RFC3339) {
		t.Fatalf("%+v", r)
	}
	if e := lastEvent(t, rt); e.Raw["expires_at"] == nil {
		t.Fatalf("block event lacks expiry: %+v", e)
	}
	raw, _ := os.ReadFile(filepath.Join(rt.Dir, "blocklist.json"))
	if !strings.Contains(string(raw), `"expires_at": `+strconv.FormatInt(exp, 10)) &&
		!strings.Contains(string(raw), `"expires_at":`+strconv.FormatInt(exp, 10)) {
		t.Fatalf("expiry not persisted: %s", raw)
	}

	// Before expiry: a new instance is killed.
	f.watchFeed <- ProcInfo{PID: 300, Name: "miner.exe"}
	waitKilled(t, f, 1)

	// After expiry: no longer enforced, even before the sweep lifts it.
	clk.Advance(61 * time.Second)
	m.enforce(ProcInfo{PID: 301, Name: "miner.exe"})
	f.mu.Lock()
	f.procs = append(f.procs, ProcInfo{PID: 301, Name: "miner.exe"})
	f.mu.Unlock()
	m.enforce(ProcInfo{PID: 301, Name: "miner.exe"})
	if k := f.killedPIDs(); len(k) != 1 {
		t.Fatalf("expired entry still enforced: %v", k)
	}

	m.expireBlocks()
	lifted := expiryEvents(rt)
	if len(lifted) != 1 {
		t.Fatalf("lift events %+v", lifted)
	}
	e := lifted[0]
	if e.CommandID != blk.ID || e.ResponseStatus != events.RespAllowed || e.Process.Name != "miner.exe" ||
		e.Raw["action"] != string(command.UnblockProcess) {
		t.Fatalf("lift event %+v", e)
	}
	bl, err := loadBlockList(rt.Dir, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	if bl.data.Names["miner.exe"].Value != "" {
		t.Fatal("expired entry still in the state file")
	}
	m.expireBlocks()
	if n := len(expiryEvents(rt)); n != 1 {
		t.Fatalf("lift reported %d times", n)
	}
	checkEvents(t, rt)
}

func waitKilled(t *testing.T, f *fakeResponder, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for len(f.killedPIDs()) < n && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if k := f.killedPIDs(); len(k) != n {
		t.Fatalf("killed %v, want %d", k, n)
	}
}

func TestBlockExpiresAtInPastRefused(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_765_000_000, 0)}
	m, rt := setupClock(t, &fakeResponder{}, clk, "")
	past := strconv.FormatInt(clk.Now().Add(-time.Second).Unix(), 10)
	r := m.Execute(context.Background(), cmd(command.BlockHash, map[string]string{"sha256": strings.Repeat("ab", 32), "expiresAt": past}))
	if r.Status != command.Failed || !strings.Contains(r.Detail, "past") {
		t.Fatalf("%+v", r)
	}
	if n, h := m.blocks.Counts(); n+h != 0 {
		t.Fatal("recorded despite refusal")
	}
	checkEvents(t, rt)
}

func TestExpiredWhileStoppedLiftsAtStart(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_765_000_000, 0)}
	dir := t.TempDir()
	h := strings.Repeat("cd", 32)
	bl, err := loadBlockList(dir, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bl.Add(blockHash, h, "cmd-old", clk.Now().Add(time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := bl.Add(blockName, "keep.exe", "cmd-keep", 0); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Hour)
	m, rt := setupClock(t, &fakeResponder{}, clk, dir)
	lifted := expiryEvents(rt)
	if len(lifted) != 1 || lifted[0].CommandID != "cmd-old" || lifted[0].Process.SHA256 != h {
		t.Fatalf("%+v", lifted)
	}
	if n, hs := m.blocks.Counts(); n != 1 || hs != 0 {
		t.Fatalf("counts %d %d", n, hs)
	}
	bl2, _ := loadBlockList(dir, clk.Now)
	if _, ok := bl2.data.Hashes[h]; ok {
		t.Fatal("expired hash still persisted")
	}
	if _, ok := bl2.Match(blockName, "KEEP.exe"); !ok {
		t.Fatal("permanent entry lost")
	}
	checkEvents(t, rt)
}

func TestReblockReplacesExpiry(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_765_000_000, 0)}
	m, _ := setupClock(t, &fakeResponder{}, clk, "")
	exp := strconv.FormatInt(clk.Now().Add(time.Minute).Unix(), 10)
	ctx := context.Background()
	first := cmd(command.BlockProcess, map[string]string{"processName": "x.exe", "expiresAt": exp})
	if r := m.Execute(ctx, first); r.Output["added"] != true {
		t.Fatalf("%+v", r)
	}
	if r := m.Execute(ctx, cmd(command.BlockProcess, map[string]string{"processName": "x.exe", "expiresAt": exp})); r.Output["added"] != false || !strings.HasPrefix(r.Detail, "already blocked;") {
		t.Fatalf("%+v", r)
	}
	// A block without expiry makes the entry permanent.
	perm := cmd(command.BlockProcess, map[string]string{"processName": "x.exe"})
	if r := m.Execute(ctx, perm); r.Output["updated"] != true {
		t.Fatalf("%+v", r)
	}
	clk.Advance(time.Hour)
	m.expireBlocks()
	if e, ok := m.blocks.Match(blockName, "x.exe"); !ok || e.CommandID != perm.ID {
		t.Fatalf("permanent re-block lost: %+v %v", e, ok)
	}
}

// TestEnforcementNeverKillsProtectedOrSelf: with enforcement on and a hash
// block matching every image, neither the sweep nor the watch kills the
// agent's own process, a protected system process or a kernel PID.
func TestEnforcementNeverKillsProtectedOrSelf(t *testing.T) {
	dir := t.TempDir()
	img := filepath.Join(dir, "img.exe")
	_ = os.WriteFile(img, []byte("same-image"), 0o755)
	sum := sha256.Sum256([]byte("same-image"))
	h := hex.EncodeToString(sum[:])
	f := &fakeResponder{procs: []ProcInfo{
		{PID: 999, Name: "agent.exe", Path: img}, // the agent itself (selfPID)
		{PID: 50, Name: "lsass.exe", Path: img},
		{PID: 4, Name: "System", Path: img},
		{PID: 60, Name: "evil.exe", Path: img},
	}}
	clk := &fakeClock{t: time.Unix(1_765_000_000, 0)}
	m, rt := setupClock(t, f, clk, "")
	enableEnforcement(t, m)
	r := m.Execute(context.Background(), cmd(command.BlockHash, map[string]string{"sha256": h}))
	if r.Status != command.Succeeded || r.Output["terminated"] != 1 || r.Output["terminateFailed"] != 3 {
		t.Fatalf("%+v", r)
	}
	for _, p := range []ProcInfo{{PID: 999, Name: "agent.exe", Path: img}, {PID: 70, Name: "csrss.exe", Path: img}, {PID: 71, Name: "winlogon.exe", Path: img}} {
		f.watchFeed <- p
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		n := 0
		for _, e := range rt.Events() {
			if e.Raw["trigger"] == "blocklist_enforcement" {
				n++
			}
		}
		if n == 3 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if k := f.killedPIDs(); len(k) != 1 || k[0] != 60 {
		t.Fatalf("killed %v", k)
	}
	n := 0
	for _, e := range checkEvents(t, rt) {
		if e.Raw["trigger"] == "blocklist_enforcement" {
			n++
			if e.ResponseStatus != events.RespFailed || !strings.Contains(e.Raw["error"].(string), "refused") {
				t.Fatalf("protected kill not refused: %+v", e)
			}
		}
	}
	if n != 3 {
		t.Fatalf("%d enforcement events, want 3", n)
	}
}

func TestBlockAgentOwnHashRefused(t *testing.T) {
	m, rt := setup(t, &fakeResponder{})
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	h, err := sha256File(exe, 0)
	if err != nil {
		t.Skip(err)
	}
	r := m.Execute(context.Background(), cmd(command.BlockHash, map[string]string{"sha256": h}))
	if r.Status != command.Failed || !strings.Contains(r.Detail, "agent") {
		t.Fatalf("%+v", r)
	}
	checkEvents(t, rt)
}

func TestBlockRecordedAndReportedWhenEnforcementOff(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_765_000_000, 0)}
	f := &fakeResponder{procs: []ProcInfo{{PID: 100, Name: "x.exe"}}}
	m, rt := setupClock(t, f, clk, "")
	exp := strconv.FormatInt(clk.Now().Add(time.Minute).Unix(), 10)
	r := m.Execute(context.Background(), cmd(command.BlockProcess, map[string]string{"processName": "x.exe", "expiresAt": exp}))
	if r.Status != command.Succeeded || r.Output["added"] != true || !strings.Contains(r.Detail, "enforcement is disabled") {
		t.Fatalf("%+v", r)
	}
	if _, ok := m.blocks.Match(blockName, "x.exe"); !ok {
		t.Fatal("not recorded")
	}
	if len(f.killedPIDs()) != 0 {
		t.Fatal("killed while enforcement is off")
	}
	clk.Advance(2 * time.Minute)
	m.expireBlocks()
	if len(expiryEvents(rt)) != 1 {
		t.Fatal("lift not reported while enforcement is off")
	}
}

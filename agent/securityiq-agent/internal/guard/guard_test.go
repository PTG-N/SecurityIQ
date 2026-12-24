package guard

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/sigkey"
)

type fakeRegistry struct {
	mu        sync.Mutex
	suspended map[string]bool
	disabled  map[string]bool
	names     []string
	isolated  bool
}

func newFakeRegistry() *fakeRegistry {
	return &fakeRegistry{suspended: map[string]bool{}, disabled: map[string]bool{},
		names: []string{"agent", Name, "respond", "prevent", "devicecontrol", "firewall", "dlp", "config", "telemetry"}}
}
func (f *fakeRegistry) CanSuspend(n string) bool {
	return n == "devicecontrol" || n == "firewall" || n == "dlp"
}
func (f *fakeRegistry) SuspendEnforcement(n string, on bool, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.suspended[n] = on
	return nil
}
func (f *fakeRegistry) Disable(_ context.Context, n, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.disabled[n] = true
	return nil
}
func (f *fakeRegistry) SetDisabled(m map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for n := range m {
		f.disabled[n] = true
	}
}
func (f *fakeRegistry) IsDisabled(n string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.disabled[n]
}
func (f *fakeRegistry) Names() []string { return f.names }
func (f *fakeRegistry) IsolationStatus() *module.IsolationStatus {
	return &module.IsolationStatus{Isolated: f.isolated}
}
func (f *fakeRegistry) isSuspended(n string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.suspended[n]
}

func quiet() *log.Logger { return log.New(io.Discard, "", 0) }

func newGuard(t *testing.T, reg *fakeRegistry) (*Guard, *moduletest.Runtime, *int) {
	t.Helper()
	root := t.TempDir()
	reapplied := 0
	g := New(Config{StateRoot: root, DeviceID: "dev-1", Registry: reg, Reapply: func() { reapplied++ }, Logger: quiet(), Version: "1.0.0"})
	rt := &moduletest.Runtime{Device: "dev-1", Dir: t.TempDir(), Module: Name}
	return g, rt, &reapplied
}

func cmd(typ command.Type, params map[string]string) command.Command {
	return command.Command{ID: string(typ) + "-1", Type: typ, DeviceID: "dev-1", Params: params}
}

func kinds(rt *moduletest.Runtime, t events.Type) []string {
	out := []string{}
	for _, e := range rt.Events() {
		if e.Type == t {
			out = append(out, e.Raw["kind"].(string))
		}
	}
	return out
}

func TestParsePolicy(t *testing.T) {
	c, err := ParsePolicy(nil)
	if err != nil || !c.uninstallProtect || c.maxPerMinute != DefaultMaxEnforcementsPerMinute || c.safeMode {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	for _, bad := range []string{
		`{"unknown": 1}`, `{"kill_switches": ["nuke"]}`, `{"modules": {"agent": false}}`, `{"modules": {"posture": false}}`,
		`{"circuit_breaker": {"max_enforcements_per_minute": 2}}`, `{"circuit_breaker": {"crash_window": "1m"}}`,
		`{"protected": {"paths": ["relative/path"]}}`, `{"protected": {"processes": ["c:\\x.exe"]}}`, `{"tamper": {"check_interval": "1s"}}`,
	} {
		if _, err := ParsePolicy(json.RawMessage(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	c, err = ParsePolicy(json.RawMessage(`{"safe_mode": true, "kill_switches": ["firewall"], "modules": {"telemetry": false},
		"protected": {"devices": ["dev-1"], "processes": ["lsass.exe"], "paths": ["/opt/critical"]},
		"circuit_breaker": {"max_enforcements_per_minute": 10, "crash_window": "30m"}, "uninstall_protection": {"enabled": false}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.safeMode || !c.kill[FeatFirewall] || c.modules["telemetry"] || !c.protectedDevices["dev-1"] || c.maxPerMinute != 10 ||
		c.crashWindow != 30*time.Minute || c.uninstallProtect || !c.protectedPath("/opt/critical/x", false) || c.protectedPath("/opt/criticality", false) {
		t.Fatalf("parsed %+v", c)
	}
}

func TestSafeModeCommandGateOverlaySuspend(t *testing.T) {
	reg := newFakeRegistry()
	g, rt, reapplied := newGuard(t, reg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := g.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	if r := g.Gate(cmd(command.BlockHash, map[string]string{"sha256": "ab"})); r != nil {
		t.Fatalf("refused before safe mode: %v", r)
	}
	res := g.Execute(ctx, cmd(command.SetSafeMode, map[string]string{"state": "on", "reason": "maintenance"}))
	if res.Status != command.Succeeded {
		t.Fatal(res)
	}
	for _, typ := range []command.Type{command.BlockHash, command.QuarantineFile, command.ApplyFirewallPolicy, command.ApplyDeviceControl,
		command.ApplyDLPPolicy, command.ApplyConfigBaseline, command.InstallSoftware, command.TerminateProcess} {
		if r := g.Gate(cmd(typ, nil)); r == nil || r.Rule != "safe_mode" {
			t.Errorf("%s not refused in safe mode: %v", typ, r)
		}
	}
	for _, typ := range []command.Type{command.IsolateEndpoint, command.ReleaseIsolation, command.UnblockHash, command.RemoveFirewallPolicy,
		command.RestoreFile, command.ScanPath, command.ResetCircuitBreaker} {
		if r := g.Gate(cmd(typ, nil)); r != nil {
			t.Errorf("%s refused in safe mode: %v", typ, r)
		}
	}
	for _, m := range []string{"firewall", "devicecontrol", "dlp"} {
		if !reg.isSuspended(m) {
			t.Errorf("%s not suspended", m)
		}
	}
	if *reapplied == 0 {
		t.Error("overlay not re-applied after the command")
	}
	ov := g.Overlay(map[string]json.RawMessage{"respond": json.RawMessage(`{"enforce_blocklist": true, "allow_hosts": ["10.0.0.1"]}`),
		"prevent": json.RawMessage(`{"auto_quarantine": {"enabled": true, "min_severity": "critical"}}`)})
	var resp, prev, cfg map[string]interface{}
	_ = json.Unmarshal(ov["respond"], &resp)
	_ = json.Unmarshal(ov["prevent"], &prev)
	_ = json.Unmarshal(ov["config"], &cfg)
	if resp["enforce_blocklist"] != false || resp["allow_hosts"] == nil {
		t.Errorf("respond overlay %v", resp)
	}
	if aq := prev["auto_quarantine"].(map[string]interface{}); aq["enabled"] != false || aq["min_severity"] != "critical" {
		t.Errorf("prevent overlay %v", prev)
	}
	if cfg["enabled"] != false {
		t.Errorf("config overlay %v", cfg)
	}
	if err := g.AllowAutoQuarantine("/tmp/x"); err == nil {
		t.Error("automatic quarantine allowed in safe mode")
	}
	g.Execute(ctx, cmd(command.SetSafeMode, map[string]string{"state": "off", "reason": "done"}))
	if r := g.Gate(cmd(command.BlockHash, nil)); r != nil {
		t.Fatalf("still refused after safe mode off: %v", r)
	}
	for _, m := range []string{"firewall", "devicecontrol", "dlp"} {
		if reg.isSuspended(m) {
			t.Errorf("%s still suspended", m)
		}
	}
	ov = g.Overlay(map[string]json.RawMessage{"respond": json.RawMessage(`{"enforce_blocklist": true}`)})
	if string(ov["respond"]) != `{"enforce_blocklist": true}` {
		t.Errorf("overlay changed respond after safe mode off: %s", ov["respond"])
	}
	k := kinds(rt, events.AgentHealth)
	if !contains(k, "guardrail_refusal") || !contains(k, "safe_mode") || !contains(k, "guard_state") {
		t.Errorf("health kinds %v", k)
	}
	if len(rt.Invalid()) != 0 {
		t.Fatalf("invalid events: %v", rt.Invalid())
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func TestKillSwitchAndProtected(t *testing.T) {
	reg := newFakeRegistry()
	g, rt, _ := newGuard(t, reg)
	if err := g.ApplyPolicy(json.RawMessage(`{"kill_switches": ["isolation"], "protected": {"devices": ["dev-1"], "processes": ["sshd"], "paths": ["/srv/db"]}}`)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = g.Start(ctx, rt)
	if r := g.Gate(cmd(command.IsolateEndpoint, nil)); r == nil || r.Rule != "kill_switch" {
		t.Fatalf("isolation kill switch: %v", r)
	}
	_ = g.ApplyPolicy(json.RawMessage(`{"protected": {"devices": ["dev-1"], "processes": ["sshd"], "paths": ["/srv/db"]}}`))
	if r := g.Gate(cmd(command.IsolateEndpoint, nil)); r == nil || r.Rule != "protected_device" {
		t.Fatalf("protected device: %v", r)
	}
	if r := g.Gate(cmd(command.IsolateEndpoint, map[string]string{command.GuardOverrideParam: "ovr-1"})); r != nil {
		t.Fatalf("override refused: %v", r)
	}
	_ = g.ApplyPolicy(json.RawMessage(`{"protected": {"processes": ["sshd"], "paths": ["/srv/db"]}}`))
	if r := g.Gate(cmd(command.TerminateProcess, map[string]string{"pid": "100", "processName": "SSHD"})); r == nil || r.Rule != "protected_process" {
		t.Fatalf("protected process: %v", r)
	}
	if r := g.Gate(cmd(command.QuarantineFile, map[string]string{"path": "/srv/db/data.bin"})); r == nil || r.Rule != "protected_path" {
		t.Fatalf("protected path: %v", r)
	}
	if r := g.Gate(cmd(command.QuarantineFile, map[string]string{"path": "/home/u/x.bin"})); r != nil {
		t.Fatalf("unprotected path refused: %v", r)
	}
}

func TestCircuitBreakerEnforcementRateAndReset(t *testing.T) {
	reg := newFakeRegistry()
	g, rt, _ := newGuard(t, reg)
	_ = g.ApplyPolicy(json.RawMessage(`{"circuit_breaker": {"max_enforcements_per_minute": 5}}`))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = g.Start(ctx, rt)
	for i := 0; i < 6; i++ {
		g.ObserveEvent(events.Event{Type: events.DeviceBlocked, Module: "devicecontrol", ResponseStatus: events.RespBlocked})
	}
	waitFor(t, func() bool { return reg.isSuspended("devicecontrol") })
	if r := g.Gate(cmd(command.ApplyDeviceControl, nil)); r == nil || r.Rule != "circuit_breaker:devicecontrol" {
		t.Fatalf("gate after trip: %v", r)
	}
	if r := g.Gate(cmd(command.ApplyFirewallPolicy, nil)); r != nil {
		t.Fatalf("another module refused: %v", r)
	}
	// Persisted: a new guard on the same state starts tripped.
	g2 := New(Config{StateRoot: g.cfg.StateRoot, DeviceID: "dev-1", Registry: reg, Logger: quiet()})
	if r := g2.Gate(cmd(command.ApplyDeviceControl, nil)); r == nil {
		t.Fatal("trip not persisted")
	}
	res := g.Execute(ctx, cmd(command.ResetCircuitBreaker, map[string]string{"module": "devicecontrol"}))
	if res.Status != command.Succeeded || reg.isSuspended("devicecontrol") {
		t.Fatalf("reset: %+v", res)
	}
	if res := g.Execute(ctx, cmd(command.ResetCircuitBreaker, map[string]string{"module": "devicecontrol"})); res.Status != command.Failed {
		t.Fatalf("second reset: %+v", res)
	}
	found := false
	for _, e := range rt.Events() {
		if e.Type == events.AgentHealth && e.Raw["kind"] == "circuit_breaker" && e.Raw["state"] == "tripped" && e.Severity == events.SevHigh {
			found = true
		}
	}
	if !found {
		t.Fatal("no circuit_breaker tripped event")
	}
}

func TestCrashBreakerAndUncleanExit(t *testing.T) {
	reg := newFakeRegistry()
	g, rt, _ := newGuard(t, reg)
	// A previous run that never stopped cleanly.
	_ = writeJSON(filepath.Join(Dir(g.cfg.StateRoot), runningFile), map[string]interface{}{"pid": 1, "started_at": "2026-12-18T00:00:00Z"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = g.Start(ctx, rt)
	if !contains(kinds(rt, events.AgentTamper), "agent_killed") {
		t.Fatal("no agent_killed")
	}
	for i := 0; i < DefaultMaxCrashes; i++ {
		g.OnPanic("firewall")
	}
	waitFor(t, func() bool { return reg.isSuspended("firewall") })
	_ = g.Stop(ctx)
	if _, err := os.Stat(filepath.Join(Dir(g.cfg.StateRoot), runningFile)); !os.IsNotExist(err) {
		t.Fatal("running marker left after a clean stop")
	}
}

func TestBudgetBreachTripsTopEmitter(t *testing.T) {
	reg := newFakeRegistry()
	g, rt, _ := newGuard(t, reg)
	now := time.Unix(1_800_000_000, 0)
	g.now = func() time.Time { return now }
	g.cfg.Stats = func() (float64, uint64, float64, uint64) { return 9, 10 << 20, 2, 150 << 20 }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = g.Start(ctx, rt)
	var over time.Time
	g.budgetTick(&over)
	for i := 0; i < 50; i++ {
		g.ObserveEvent(events.Event{Type: events.FirewallBlock, Module: "firewall"})
	}
	g.ObserveEvent(events.Event{Type: events.DLPMatch, Module: "dlp"})
	now = now.Add(6 * time.Minute)
	g.budgetTick(&over)
	if !reg.isSuspended("firewall") || reg.isSuspended("dlp") {
		t.Fatalf("budget trip: firewall %v dlp %v", reg.isSuspended("firewall"), reg.isSuspended("dlp"))
	}
}

func TestModuleDisableAndRestart(t *testing.T) {
	reg := newFakeRegistry()
	g, rt, _ := newGuard(t, reg)
	restarted := make(chan struct{}, 1)
	g.cfg.Restart = func() { restarted <- struct{}{} }
	_ = g.ApplyPolicy(json.RawMessage(`{"modules": {"telemetry": false}}`))
	if d := g.DisabledAtStart(); d["telemetry"] == "" {
		t.Fatalf("disabled at start %v", d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = g.Start(ctx, rt)
	_ = g.ApplyPolicy(json.RawMessage(`{"modules": {"telemetry": false, "prevent": false}}`))
	g.Reconcile(true)
	if !reg.IsDisabled("prevent") {
		t.Fatal("prevent not disabled at run time")
	}
	_ = g.ApplyPolicy(json.RawMessage(`{"modules": {"prevent": false}}`))
	g.Reconcile(true)
	select {
	case <-restarted:
	case <-time.After(10 * time.Second):
		t.Fatal("no restart after a module was turned back on")
	}
	if ps := ReadPlannedStop(g.cfg.StateRoot); !ps.Valid(time.Now()) || ps.Purpose != "restart" {
		t.Fatalf("planned stop %+v", ps)
	}
	reg.isolated = true
	_ = g.ApplyPolicy(json.RawMessage(`{"modules": {"prevent": false, "respond": false}}`))
	g.Reconcile(true)
	if reg.IsDisabled("respond") {
		t.Fatal("respond disabled while isolated")
	}
}

func TestRollbackUnstagesAndRejects(t *testing.T) {
	reg := newFakeRegistry()
	g, rt, _ := newGuard(t, reg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = g.Start(ctx, rt)
	staged := filepath.Join(g.cfg.StateRoot, "artifacts", "ARTIFACT_KIND_AGENT_BINARY", "current")
	_ = os.MkdirAll(filepath.Dir(staged), 0o700)
	_ = os.WriteFile(staged, []byte("bad build"), 0o600)
	sum := sha256.Sum256([]byte("bad build"))
	res := g.Execute(ctx, cmd(command.RollbackAgentUpdate, map[string]string{"version": "2.0.0", "sha256": hex.EncodeToString(sum[:])}))
	if res.Status != command.Succeeded || res.Output["unstaged"] != true {
		t.Fatalf("%+v", res)
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatal("staged binary still there")
	}
	if !rejected(filepath.Join(g.cfg.StateRoot, "update"), hex.EncodeToString(sum[:])) {
		t.Fatal("not rejected")
	}
}

type tokenSigner struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newSigner(t *testing.T) tokenSigner {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return tokenSigner{pub, priv}
}

func (s tokenSigner) token(id, device, tenant, purpose string, nbf, naf time.Time) string {
	p := TokenSigningBytes(id, device, tenant, purpose, nbf.Unix(), naf.Unix())
	return FormatToken(p, ed25519.Sign(s.priv, p))
}

func TestAuthorizeUninstall(t *testing.T) {
	root := t.TempDir()
	s := newSigner(t)
	keys := sigkey.FromEd25519(s.pub)
	now := time.Now()
	in := AuthorizeInput{StateRoot: root, DeviceID: "dev-1", TenantID: "ten-1", Enrolled: true, Keys: keys, Now: now}

	if r := Authorize(in); r.Allowed {
		t.Fatal("allowed without a token")
	}
	recs := drainQueue(root)
	if len(recs) != 1 || recs[0].Kind != "uninstall_refused" || recs[0].Event != "agent_tamper" {
		t.Fatalf("records %+v", recs)
	}
	bad := in
	bad.Token = s.token("t-0", "dev-2", "ten-1", "uninstall", now, now.Add(time.Hour))
	if r := Authorize(bad); r.Allowed {
		t.Fatal("token for another device accepted")
	}
	bad.Token = s.token("t-0", "dev-1", "ten-1", "uninstall", now.Add(-3*time.Hour), now.Add(-2*time.Hour))
	if r := Authorize(bad); r.Allowed {
		t.Fatal("expired token accepted")
	}
	other := newSigner(t)
	bad.Token = other.token("t-0", "dev-1", "ten-1", "uninstall", now, now.Add(time.Hour))
	if r := Authorize(bad); r.Allowed {
		t.Fatal("token signed by another key accepted")
	}
	ok := in
	ok.Token = s.token("t-1", "dev-1", "ten-1", "uninstall", now.Add(-time.Minute), now.Add(time.Hour))
	if r := Authorize(ok); !r.Allowed || r.Via != "token" {
		t.Fatalf("valid token refused: %+v", r)
	}
	if ps := ReadPlannedStop(root); !ps.Valid(now) || ps.TokenID != "t-1" {
		t.Fatalf("planned stop %+v", ps)
	}
	if r := Authorize(ok); r.Allowed {
		t.Fatal("replayed token accepted")
	}
	// Offline code: once.
	_ = writeJSON(filepath.Join(Dir(root), codeFile), codeVerifier{Verifier: OfflineCodeVerifier("ABCDE-FGHIJ-KLMNO-PQRST", "dev-1", "g1"), Generation: "g1"})
	_ = os.Remove(filepath.Join(Dir(root), usedFile)) // forget failures from above
	c := in
	c.Code = "wrong-code"
	if r := Authorize(c); r.Allowed {
		t.Fatal("wrong code accepted")
	}
	c.Code = "abcde fghij klmno pqrst"
	if r := Authorize(c); !r.Allowed || r.Via != "offline_code" {
		t.Fatalf("code refused: %+v", r)
	}
	if r := Authorize(c); r.Allowed {
		t.Fatal("code accepted twice")
	}
	// Lockout after five failures.
	_ = os.Remove(filepath.Join(Dir(root), usedFile))
	c.Code = "nope"
	for i := 0; i < maxFailures; i++ {
		Authorize(c)
	}
	ok.Token = s.token("t-2", "dev-1", "ten-1", "uninstall", now, now.Add(time.Hour))
	if r := Authorize(ok); r.Allowed {
		t.Fatal("accepted while locked out")
	}
	// Protection off by policy, and a device that never enrolled.
	_ = writeJSON(filepath.Join(Dir(root), protectionFile), protection{Enabled: false})
	if r := Authorize(in); !r.Allowed || r.Via != "protection_off" {
		t.Fatalf("%+v", r)
	}
	if r := Authorize(AuthorizeInput{StateRoot: t.TempDir()}); !r.Allowed || r.Via != "not_enrolled" {
		t.Fatalf("%+v", r)
	}
}

type fakeService struct {
	mu       sync.Mutex
	active   bool
	stopping bool
	starts   int
}

func (f *fakeService) Active(string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active, nil
}
func (f *fakeService) Start(string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts++
	f.active = true
	return nil
}
func (f *fakeService) SystemStopping() bool { return f.stopping }

func TestWatchdogTick(t *testing.T) {
	root := t.TempDir()
	svc := &fakeService{}
	o := WatchdogOptions{StateRoot: root, AgentUnit: "securityiq-agent.service", Service: svc, Logger: quiet()}
	var restarts []time.Time
	WatchdogTick(o, &restarts)
	if svc.starts != 1 {
		t.Fatal("not restarted")
	}
	recs := drainQueue(root)
	if len(recs) != 1 || recs[0].Kind != "service_stopped" || recs[0].Source != "watchdog" {
		t.Fatalf("%+v", recs)
	}
	svc.active = false
	_ = WritePlannedStop(root, PlannedStop{Purpose: "uninstall", Until: time.Now().Add(time.Hour)})
	WatchdogTick(o, &restarts)
	if svc.starts != 1 {
		t.Fatal("restarted during an authorised stop")
	}
	ClearPlannedStop(root)
	svc.stopping = true
	WatchdogTick(o, &restarts)
	if svc.starts != 1 {
		t.Fatal("restarted during shutdown")
	}
	svc.stopping = false
	for i := 0; i < 10; i++ {
		svc.active = false
		WatchdogTick(o, &restarts)
	}
	if svc.starts != 5 {
		t.Fatalf("restart rate limit: %d starts", svc.starts)
	}
}

func TestQueueDrainedAsEvents(t *testing.T) {
	reg := newFakeRegistry()
	g, rt, _ := newGuard(t, reg)
	_ = QueueRecord(g.cfg.StateRoot, Record{Event: "agent_tamper", Kind: "service_stopped", Severity: "high", Source: "watchdog"})
	_ = QueueRecord(g.cfg.StateRoot, Record{Event: "agent_health", Kind: "planned_stop", Severity: "info", Source: "authorize-uninstall"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = g.Start(ctx, rt)
	if !contains(kinds(rt, events.AgentTamper), "service_stopped") || !contains(kinds(rt, events.AgentHealth), "planned_stop") {
		t.Fatalf("%v %v", kinds(rt, events.AgentTamper), kinds(rt, events.AgentHealth))
	}
}

func TestConfigFileChangeIsTamper(t *testing.T) {
	reg := newFakeRegistry()
	g, rt, _ := newGuard(t, reg)
	f := filepath.Join(t.TempDir(), "config.json")
	_ = os.WriteFile(f, []byte(`{}`), 0o600)
	g.cfg.Files = []string{f}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = g.Start(ctx, rt)
	if contains(kinds(rt, events.AgentTamper), "config_changed") {
		t.Fatal("first sight reported")
	}
	_ = os.WriteFile(f, []byte(`{"server_url": "https://evil"}`), 0o600)
	g.periodicChecks()
	if !contains(kinds(rt, events.AgentTamper), "config_changed") {
		t.Fatal("change not reported")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}

// Golden vectors shared with services/security-api/src/modules/agent-guard/guard-core.spec.ts.
func TestGoldenVectorsMatchServer(t *testing.T) {
	if v := OfflineCodeVerifier("ABCDE-FGHIJ-KLMNO-PQRST", "DEV-1", "g1"); v != "7c3429344e20d1855a6a439128cdd5d99c214c74e20ad02808664ef4aa508fcf" {
		t.Fatalf("verifier %s", v)
	}
	want := "29:securityiq-uninstall-token-v1\n3:t-1\n5:DEV-1\n5:ten-1\n9:uninstall\n10:1800000000\n10:1800003600\n"
	if got := string(TokenSigningBytes("t-1", "DEV-1", "ten-1", "uninstall", 1800000000, 1800003600)); got != want {
		t.Fatalf("token bytes %q", got)
	}
}

// Decision 17: the gate refuses APPLY_APP_CONTROL_POLICY only in enforce
// mode; app_control_event blocks feed the appcontrol breaker.
func TestAppControlEnforceOnlyGate(t *testing.T) {
	g := New(Config{StateRoot: t.TempDir(), DeviceID: "DEV-1"})
	c, err := ParsePolicy(json.RawMessage(`{"safe_mode": true, "protected": {"devices": ["DEV-1"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	g.pol = c
	audit := command.Command{ID: "a", Type: command.ApplyAppControlPolicy, Params: map[string]string{"policySha256": strings.Repeat("ab", 32), "mode": "audit"}}
	if r := g.gate(audit); r != nil {
		t.Fatalf("audit refused: %v", r)
	}
	enf := command.Command{ID: "e", Type: command.ApplyAppControlPolicy, Params: map[string]string{"policySha256": strings.Repeat("ab", 32), "mode": "enforce"}}
	if r := g.gate(enf); r == nil || r.Rule != "safe_mode" {
		t.Fatalf("enforce in safe mode: %v", r)
	}
	c2, _ := ParsePolicy(json.RawMessage(`{"protected": {"devices": ["DEV-1"]}}`))
	g.pol = c2
	if r := g.gate(enf); r == nil || r.Rule != "protected_device" {
		t.Fatalf("enforce on a protected device: %v", r)
	}
	enf.Params["guardOverride"] = "ovr-1"
	if r := g.gate(enf); r != nil {
		t.Fatalf("enforce with override: %v", r)
	}
	if r := g.gate(command.Command{ID: "r", Type: command.RemoveAppControlPolicy}); r != nil {
		t.Fatalf("remove refused: %v", r)
	}
	if !isEnforcement(events.Event{Type: events.AppControlEvent, ResponseStatus: events.RespBlocked}) ||
		isEnforcement(events.Event{Type: events.AppControlEvent, ResponseStatus: events.RespDetected}) {
		t.Fatal("app_control_event enforcement classification")
	}
	if suspenderModule[FeatAppControl] != "appcontrol" || moduleFeatures["appcontrol"][0] != FeatAppControl {
		t.Fatal("appcontrol is not wired as a suspender with its breaker")
	}
}

// Decision 17: the ransomware guard's automatic stop and isolation are
// refused in safe mode, under a kill switch, on a protected device and for
// protected processes; ENABLE_BITLOCKER is a config_enforce command; a
// ransomguard detection that stopped a tree counts for its breaker.
func TestRansomwareGuardrails(t *testing.T) {
	g, _, _ := newGuard(t, newFakeRegistry())
	if err := g.AllowAutoTerminate([]string{"evil.exe"}); err != nil {
		t.Fatalf("default: %v", err)
	}
	if err := g.AllowAutoIsolate(); err != nil {
		t.Fatalf("default isolate: %v", err)
	}
	for policy, wantRule := range map[string]string{
		`{"kill_switches": ["ransomware_guard"]}`:    "kill_switch",
		`{"kill_switches": ["process_block"]}`:       "kill_switch",
		`{"safe_mode": true}`:                        "safe_mode",
		`{"protected": {"devices": ["dev-1"]}}`:      "protected_device",
		`{"protected": {"processes": ["evil.exe"]}}`: "protected_process",
	} {
		if err := g.ApplyPolicy(json.RawMessage(policy)); err != nil {
			t.Fatal(err)
		}
		err := g.AllowAutoTerminate([]string{"Evil.exe"})
		if err == nil || !strings.HasPrefix(err.(*Refusal).Rule, wantRule) {
			t.Errorf("%s: AllowAutoTerminate = %v, want rule %s", policy, err, wantRule)
		}
	}
	for _, policy := range []string{`{"kill_switches": ["isolation"]}`, `{"kill_switches": ["ransomware_guard"]}`, `{"protected": {"devices": ["dev-1"]}}`} {
		_ = g.ApplyPolicy(json.RawMessage(policy))
		if g.AllowAutoIsolate() == nil {
			t.Errorf("%s: automatic isolation allowed", policy)
		}
	}
	if FeatureOf(command.EnableBitLocker) != FeatConfigEnforce || FeatureOf(command.EscrowBitLockerKey) != "" {
		t.Fatal("BitLocker command features")
	}
	stop := events.Event{Type: events.Detection, Module: "ransomguard", ResponseStatus: events.RespBlocked}
	if !isEnforcement(stop) {
		t.Fatal("a stopped tree is not counted")
	}
	stop.ResponseStatus = events.RespDetected
	if isEnforcement(stop) {
		t.Fatal("a detection without a stop is counted")
	}
}

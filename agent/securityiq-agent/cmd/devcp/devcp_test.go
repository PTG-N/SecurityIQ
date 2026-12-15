package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/config"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
	cfgmod "github.com/securityiq/agent/internal/modules/config"
	"github.com/securityiq/agent/internal/modules/inventory"
	"github.com/securityiq/agent/internal/modules/patch"
	"github.com/securityiq/agent/internal/modules/posture"
	"github.com/securityiq/agent/internal/modules/prevent"
	"github.com/securityiq/agent/internal/modules/respond"
	"github.com/securityiq/agent/internal/modules/software"
	"github.com/securityiq/agent/internal/modules/telemetry"
	"github.com/securityiq/agent/internal/rules"
	"github.com/securityiq/agent/internal/supervisor"
)

// syncBuffer is a goroutine-safe console sink.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func startDevcp(t *testing.T, alg string) (*server, string, *syncBuffer) {
	t.Helper()
	dir := t.TempDir()
	out := &syncBuffer{}
	s, err := newServer(serveOptions{Dir: dir, Addr: "127.0.0.1:0", AdminAddr: "127.0.0.1:0", KeyAlg: alg,
		PollHold: 300 * time.Millisecond, Out: out})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return s, dir, out
}

// probe stands in for the software module: it fetches the signed package
// through the real runtime and completes the command later (accepted →
// final), and emits one event per command.
type probe struct {
	mu sync.Mutex
	rt module.Runtime
}

func (p *probe) Name() string     { return "software" }
func (p *probe) Supported() error { return nil }
func (p *probe) Start(_ context.Context, rt module.Runtime) error {
	p.mu.Lock()
	p.rt = rt
	p.mu.Unlock()
	return nil
}
func (p *probe) Stop(context.Context) error { return nil }
func (p *probe) Health() module.Health      { return module.Health{State: module.Healthy} }
func (p *probe) Handles() []command.Type    { return []command.Type{command.InstallSoftware} }
func (p *probe) ApplyPolicy(json.RawMessage) error {
	return nil
}
func (p *probe) Execute(_ context.Context, c command.Command) command.Result {
	p.mu.Lock()
	rt := p.rt
	p.mu.Unlock()
	go func() {
		pkgs := rt.(module.SoftwarePackages)
		pkg, err := pkgs.FetchSoftwarePackage(context.Background(), c.Params["softwareId"])
		res := command.Result{CommandID: c.ID, Type: c.Type}
		if err != nil {
			res.Status, res.Detail = command.Failed, err.Error()
		} else {
			res.Status, res.Detail = command.Succeeded, "verified "+pkg.Manifest.Product.Name
			res.Output = map[string]interface{}{"sha256": pkg.Manifest.SHA256, "format": pkg.Manifest.Format}
			_ = rt.Emit(events.Event{Type: events.ResponseAction, Severity: events.SevInfo, OccurredAt: time.Now(),
				CommandID: c.ID, ResponseStatus: events.RespAllowed,
				File: &events.File{Path: pkg.Path, SHA256: pkg.Manifest.SHA256}})
		}
		rt.CompleteCommand(res)
	}()
	return command.Result{Status: command.Accepted, Detail: "fetching package"}
}

// testBundle has one rule that passes and one that fails on testSweep.
func testBundle() (*rules.Bundle, error) {
	var b rules.Bundle
	err := json.Unmarshal([]byte(`{"bundle_id": "devcp-test", "version": "1", "rules": [
	  {"rule_id": "FW-1", "version": "1", "name": "Firewall on", "severity": "high", "domain": "network",
	   "status": "active", "assert": [{"table": "firewall", "require": "all",
	     "conditions": [{"field": "enabled", "op": "eq", "value": "on"}]}]},
	  {"rule_id": "AV-1", "version": "1", "name": "AV on", "severity": "high", "domain": "endpoint",
	   "status": "active", "assert": [{"table": "av", "require": "all",
	     "conditions": [{"field": "enabled", "op": "eq", "value": "on"}]}]}]}`), &b)
	return &b, err
}

func testSweep(id string) *collect.Snapshot {
	return &collect.Snapshot{DeviceID: id, Hostname: "vm", Platform: runtime.GOOS, CollectedAt: time.Now().UTC(),
		Tables: map[string]*collect.Table{
			"firewall": {Name: "firewall", Supported: true, Rows: []collect.Row{{"enabled": "off"}}},
			"av":       {Name: "av", Supported: true, Rows: []collect.Row{{"enabled": "on"}}},
		}}
}

func cli(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String() + errb.String()
}

func TestAgentAgainstDevcp(t *testing.T) {
	for _, alg := range []string{"p256", "ed25519"} {
		t.Run(alg, func(t *testing.T) { testAgentAgainstDevcp(t, alg) })
	}
}

func testAgentAgainstDevcp(t *testing.T, alg string) {
	s, dir, console := startDevcp(t, alg)
	if !strings.Contains(console.String(), "TEST CONTROL PLANE - NOT FOR PRODUCTION") {
		t.Fatal("banner missing")
	}
	waitFor(t, "agent command line on the console", func() bool {
		return strings.Contains(console.String(), "--server "+s.URL()+" --ca ")
	})
	wantAlg := map[string]string{"p256": "ES256", "ed25519": "Ed25519"}[alg]
	if s.keys.alg() != wantAlg {
		t.Fatalf("command key %s, want %s", s.keys.alg(), wantAlg)
	}
	for _, f := range []string{caKeyFile, serverKeyFile, commandKeyFile, "admin.token", "enrolment.token"} {
		st, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v, want 0600", f, st.Mode().Perm())
		}
	}

	// The agent pins devcp's CA exactly as `serve --ca` does.
	caPEM, err := os.ReadFile(filepath.Join(dir, caCertFile))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("ca.pem")
	}
	tok := strings.TrimSpace(readFile(t, filepath.Join(dir, "enrolment.token")))
	// The posture module is wired exactly as `serve` wires it: supervisor
	// spool, delivery through the agent's mTLS client.
	state := t.TempDir()
	cfg := config.Default()
	cfg.ServerURL, cfg.StateDir = s.URL(), state
	sup, err := supervisor.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pm := &posture.Module{Bundle: testBundle, Sweep: testSweep,
		Deliver: func(snap *collect.Snapshot, r []rules.Result) error { _, err := sup.Deliver(snap, r); return err }}
	a, err := agent.New(agent.Config{ServerURL: s.URL(), StateDir: state, EnrolmentToken: tok, RootCAs: roots,
		Modules: []module.Module{&probe{}, pm}, Logger: log.New(io.Discard, "", 0),
		UploadInterval: 50 * time.Millisecond, MaxBackoff: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	sup.UseReporter(func(b interface{}) (int, error) { return a.ReportPosture(context.Background(), b) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	defer func() { cancel(); <-done }()

	waitFor(t, "enrolment and hello", func() bool {
		d, err := s.resolveDevice("first")
		if err != nil {
			return false
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		return d.DeviceID == a.DeviceID() && len(d.SupportedCommands) > 0
	})
	if code, out := cli(t, "devices", "-dir", dir); code != 0 || !strings.Contains(out, a.DeviceID()) {
		t.Fatalf("devices: %d %s", code, out)
	}
	// Posture arrives over mTLS and devcp shows it; the module is healthy.
	waitFor(t, "posture report", func() bool { return strings.Contains(console.String(), "POSTURE "+a.DeviceID()) })
	if code, out := cli(t, "posture", "-dir", dir, "first"); code != 0 ||
		!strings.Contains(out, "1 pass, 1 fail (1 actionable)") || !strings.Contains(out, "FW-1") {
		t.Fatalf("posture: %d %s", code, out)
	}
	waitFor(t, "posture healthy in heartbeat", func() bool {
		_, out := cli(t, "devices", "-dir", dir)
		return strings.Contains(out, "posture=healthy") && strings.Contains(out, "posture: 1 pass")
	})
	if !strings.Contains(readFile(t, filepath.Join(dir, "posture.jsonl")), `"rule_results"`) {
		t.Fatal("posture.jsonl lacks the full report")
	}
	// The token was single use.
	if strings.TrimSpace(readFile(t, filepath.Join(dir, "enrolment.token"))) == tok {
		t.Fatal("enrolment token not rotated after use")
	}

	// A harmless command, accepted by the agent's own verifier.
	code, out := cli(t, "send", "-dir", dir, "-wait", "10", "first", "REFRESH_POLICY")
	if code != 0 || !strings.Contains(out, "REFRESH_POLICY") || !strings.Contains(out, "SUCCEEDED") {
		t.Fatalf("send REFRESH_POLICY: %d\n%s", code, out)
	}

	// Commands that a real server could not issue are refused by devcp.
	for _, bad := range [][]string{
		{"first", "RUN_SHELL", "cmd=whoami"},
		{"first", "REFRESH_POLICY", "extra=1"},
		{"first", "TERMINATE_PROCESS", "pid=4", "processName=x.exe"},
		{"first", "QUARANTINE_FILE", "path=relative.txt"},
	} {
		if code, out := cli(t, append([]string{"send", "-dir", dir, "-wait", "1"}, bad...)...); code == 0 {
			t.Fatalf("devcp queued %v: %s", bad, out)
		}
	}

	// A signed policy (the shipped example) is applied and acknowledged.
	code, out = cli(t, "policy", "-dir", dir, "-wait", "10", "first", filepath.Join("examples", "test-policy.json"))
	if code != 0 || !strings.Contains(out, "applied by every module") {
		t.Fatalf("policy: %d\n%s", code, out)
	}
	var stored map[string]interface{}
	if err := json.Unmarshal([]byte(readFile(t, policyPath(dir, a.DeviceID()))), &stored); err != nil {
		t.Fatal(err)
	}
	if _, ok := stored["sections"].(map[string]interface{})["_comment"]; ok {
		t.Fatal("comment key was sent as a policy section")
	}

	// Software package: manifest + package, verified by the agent.
	pkgFile := filepath.Join(t.TempDir(), "example.msi")
	if err := os.WriteFile(pkgFile, bytes.Repeat([]byte("pretend msi "), 1000), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out = cli(t, "package", "add", "example-tool", pkgFile, "-dir", dir,
		"--product-code", "{12345678-1234-1234-1234-123456789abc}", "--name", "Example Tool", "--version", "1.0",
		"--platform", runtime.GOOS, "--arch", runtime.GOARCH)
	if code != 0 {
		t.Fatalf("package add: %d %s", code, out)
	}
	code, out = cli(t, "send", "-dir", dir, "-wait", "15", "first", "INSTALL_SOFTWARE", "softwareId=example-tool")
	if code != 0 || !strings.Contains(out, "ACCEPTED") || !strings.Contains(out, "SUCCEEDED: verified Example Tool") {
		t.Fatalf("INSTALL_SOFTWARE: %d\n%s", code, out)
	}
	if !strings.Contains(out, "approval_ref") || !strings.Contains(out, "decision gates were skipped") {
		t.Fatalf("test-mode approval note missing:\n%s", out)
	}

	// A package that no longer matches its manifest is refused by the agent.
	code, out = cli(t, "package", "add", "other-tool", pkgFile, "-dir", dir,
		"--product-code", "{12345678-1234-1234-1234-123456789abc}", "--name", "Other", "--platform", runtime.GOOS, "--arch", runtime.GOARCH)
	if code != 0 {
		t.Fatal(out)
	}
	if err := os.WriteFile(filepath.Join(dir, "artifacts", kindPackage, "other-tool"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out = cli(t, "send", "-dir", dir, "-wait", "15", "first", "INSTALL_SOFTWARE", "softwareId=other-tool")
	if code == 0 || !strings.Contains(out, "FAILED") {
		t.Fatalf("tampered package accepted: %d\n%s", code, out)
	}

	// Logs.
	waitFor(t, "event in events.jsonl", func() bool {
		return strings.Contains(readFile(t, filepath.Join(dir, "events.jsonl")), `"event_type":"response_action"`)
	})
	if code, out := cli(t, "events", "-dir", dir, "-type", "response_action"); code != 0 || !strings.Contains(out, "EVENT response_action") {
		t.Fatalf("events: %d %s", code, out)
	}
	// status -json: what windows-soak.ps1 reads.
	code, out = cli(t, "status", "-dir", dir, "-json")
	if code != 0 {
		t.Fatalf("status: %d %s", code, out)
	}
	var st statusReport
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatalf("status -json: %v\n%s", err, out)
	}
	if st.AgentURL != s.URL() || st.EnrolmentToken == "" || !filepath.IsAbs(st.CAPath) || filepath.Base(st.CAPath) != caCertFile {
		t.Fatalf("status: url %q token %q ca %q", st.AgentURL, st.EnrolmentToken, st.CAPath)
	}
	if len(st.Devices) != 1 || st.Devices[0].Modules["software"] != "healthy" {
		t.Fatalf("status devices: %+v", st.Devices)
	}
	if st.EventsTotal == 0 || st.EventsByType["response_action"] == 0 || st.Commands["succeeded"] == 0 {
		t.Fatalf("status counts: total %d by type %v commands %v", st.EventsTotal, st.EventsByType, st.Commands)
	}
	if code, out := cli(t, "status", "-dir", dir); code != 0 || !strings.Contains(out, "response_action") {
		t.Fatalf("status text: %d %s", code, out)
	}

	res := readFile(t, filepath.Join(dir, "results.jsonl"))
	for _, want := range []string{`"kind":"policy_ack"`, `"COMMAND_STATUS_ACCEPTED"`, `"COMMAND_STATUS_SUCCEEDED"`} {
		if !strings.Contains(res, want) {
			t.Fatalf("results.jsonl lacks %s:\n%s", want, res)
		}
	}
	if code, out := cli(t, "results", "-dir", dir, "-n", "0"); code != 0 || !strings.Contains(out, "POLICY-ACK") {
		t.Fatalf("results: %d %s", code, out)
	}
}

func TestAdminAPIRequiresToken(t *testing.T) {
	s, _, _ := startDevcp(t, "p256")
	resp, err := http.Get("http://" + s.adminLn.Addr().String() + "/admin/devices")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("admin API without token: %d", resp.StatusCode)
	}
}

func TestNonLoopbackRefused(t *testing.T) {
	dir := t.TempDir()
	_, err := newServer(serveOptions{Dir: dir, Addr: "0.0.0.0:0", AdminAddr: "127.0.0.1:0", Out: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "-i-understand-this-is-a-test-server") {
		t.Fatalf("non-loopback address accepted: %v", err)
	}
	if code, out := cli(t, "serve", "-dir", dir, "-addr", ":8443"); code == 0 || !strings.Contains(out, "not a loopback") {
		t.Fatalf("serve on all interfaces: %d %s", code, out)
	}
	// The admin API is loopback only, even with the flag.
	_, err = newServer(serveOptions{Dir: dir, Addr: "127.0.0.1:0", AdminAddr: "0.0.0.0:0", AllowNonLoopback: true, Out: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("non-loopback admin address accepted: %v", err)
	}
	// With the flag a non-loopback agent address is allowed.
	s, err := newServer(serveOptions{Dir: dir, Addr: "0.0.0.0:0", AdminAddr: "127.0.0.1:0", AllowNonLoopback: true, Out: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	s.close() // every log, posture.jsonl included, or TempDir cleanup fails on Windows
}

func TestProductionRefused(t *testing.T) {
	t.Setenv("SECURITYIQ_ENV", "production")
	dir := t.TempDir()
	if _, err := newServer(serveOptions{Dir: dir, Addr: "127.0.0.1:0", AdminAddr: "127.0.0.1:0", Out: io.Discard}); err == nil {
		t.Fatal("started with SECURITYIQ_ENV=production")
	}
	for _, args := range [][]string{{"serve", "-dir", dir}, {"devices", "-dir", dir}} {
		if code, out := cli(t, args...); code == 0 || !strings.Contains(out, "production") {
			t.Fatalf("%v: %d %s", args, code, out)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, commandKeyFile)); err == nil {
		t.Fatal("keys generated in production")
	}
}

func TestKeyTypeIsNeverSwapped(t *testing.T) {
	dir := t.TempDir()
	if _, err := loadOrCreateKeys(dir, "ed25519", nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateKeys(dir, "p256", nil, io.Discard); err == nil {
		t.Fatal("command key silently replaced")
	}
	if _, err := loadOrCreateKeys(dir, "rsa", nil, io.Discard); err == nil {
		t.Fatal("unknown key type accepted")
	}
}

// The shipped example policies must pass every module's own policy parser.
func TestExamplePoliciesAreValid(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("examples", "*.json"))
	if len(files) == 0 {
		t.Fatal("no example policies")
	}
	parsers := map[string]func(json.RawMessage) error{
		"posture":   func(s json.RawMessage) error { return (&posture.Module{}).ApplyPolicy(s) },
		"telemetry": func(s json.RawMessage) error { _, err := telemetry.ParseConfig(s); return err },
		"respond":   func(s json.RawMessage) error { _, err := respond.ParseConfig(s); return err },
		"prevent":   func(s json.RawMessage) error { _, err := prevent.ParsePolicy(s); return err },
		"inventory": func(s json.RawMessage) error { _, err := inventory.ParsePolicy(s); return err },
		"patch":     func(s json.RawMessage) error { return patch.New().ApplyPolicy(s) },
		"software":  func(s json.RawMessage) error { return software.New().ApplyPolicy(s) },
		"config":    func(s json.RawMessage) error { return cfgmod.New().ApplyPolicy(s) },
	}
	for _, f := range files {
		sections, err := readPolicyFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for name, sec := range sections {
			parse, ok := parsers[name]
			if !ok {
				t.Fatalf("%s: section %q is not a module", f, name)
			}
			if err := parse(sec); err != nil {
				t.Fatalf("%s: %s: %v", f, name, err)
			}
		}
		if f == filepath.Join("examples", "test-policy.json") {
			cfg, _ := respond.ParseConfig(sections["respond"])
			if !cfg.EnforceBlocklist || len(cfg.AllowHosts) == 0 {
				t.Fatalf("test-policy.json must enforce the blocklist and allow the control plane: %+v", cfg)
			}
		}
	}
}

func TestParseParamsRelativeExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	p, err := parseParams([]string{"processName=siq-test.exe", "expiresAt=+2m"}, now)
	if err != nil || p["expiresAt"] != "1800000120" || p["processName"] != "siq-test.exe" {
		t.Fatalf("%v %v", p, err)
	}
	if _, err := parseParams([]string{"novalue"}, now); err == nil {
		t.Fatal("accepted a parameter without =")
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

//go:build windows

package appcontrol

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module/moduletest"
	"github.com/securityiq/agent/internal/modules/patch/runner"
)

// TestAppControlOnDisposableRunner deploys real Windows App Control policies
// with the real module and backend, so it runs only on a GitHub-hosted
// runner (a disposable VM), never on a developer machine or a managed
// device (APP-CONTROL.md 9):
//
//  1. audit policy applied; an unsigned test program runs and CodeIntegrity
//     3076 arrives as app_control_event "detected";
//  2. enforce policy applied; the test program is blocked (3077, "blocked")
//     while whoami.exe (Microsoft-signed) still runs;
//  3. enforce policy plus a supplemental hash rule built from the 3076
//     event's Authenticode hash: the test program runs again;
//  4. remove (audit first): the test program runs; on builds that unload
//     only at restart the audit variant stays loaded and blocks nothing.
//
// Every step logs what Windows reported, so the CI log is the evidence.
func TestAppControlOnDisposableRunner(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("SIQ_APPCTL_RUNNER_TEST") != "1" {
		t.Skip("deploys App Control policies: runs only on a GitHub-hosted (disposable) runner, alone (SIQ_APPCTL_RUNNER_TEST=1): " +
			"while enforcing, other unsigned test binaries would be blocked")
	}
	t.Logf("Windows build %d, CiTool present: %v", osBuild(), runner.Exec{}.Available(runner.CiTool))

	// The test program: a copy of this test binary in a user-writable folder,
	// unsigned and allowed by no Microsoft rule.
	probeDir := filepath.Join(os.TempDir(), "siq-appctl-ci")
	_ = os.MkdirAll(probeDir, 0o755)
	probe := filepath.Join(probeDir, "siq-ci-probe.exe")
	self, _ := os.Executable()
	copyFile(t, self, probe)
	runProbe := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, probe, "-test.run=^$").CombinedOutput()
		if err != nil {
			t.Logf("probe: %v %s", err, strings.TrimSpace(string(out)))
		}
		return err
	}
	runWhoami := func() error {
		out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), `System32\whoami.exe`)).CombinedOutput()
		t.Logf("whoami: %v %s", err, strings.TrimSpace(string(out)))
		return err
	}
	if err := runProbe(); err != nil {
		t.Fatalf("the probe does not run before any policy: %v", err)
	}

	// A state folder like the agent's (C:\ProgramData\SecurityIQ\...): no 8.3
	// short names, which the agent refuses to pass to a process.
	state := filepath.Join(os.Getenv("SystemDrive")+`\`, "SecurityIQ-ci", "appcontrol")
	_ = os.RemoveAll(state)
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(filepath.Dir(state)) })
	rt := &moduletest.Runtime{Dir: state, Module: Name}
	m := New()
	m.agentPath = `C:\Program Files\SecurityIQ\securityiq-agent.exe` // the agent's installed path (the self-check is unit-tested)
	m.pollTick, m.verifyTk = time.Hour, time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	if m.beErr != nil {
		t.Fatalf("THIS RUNNER CANNOT MANAGE APP CONTROL: %v", m.beErr)
	}
	t.Logf("backend method: %s; health: %+v", m.be.Method(), m.Health())
	listPolicies(t, m)
	t.Cleanup(func() {
		r := m.Execute(context.Background(), command.Command{ID: "ci-cleanup", Type: command.RemoveAppControlPolicy})
		t.Logf("cleanup remove: %s %s", r.Status, r.Detail)
	})

	cursor := m.initCursor(ctx)
	apply := func(mode, version string, suppHash string) {
		t.Helper()
		sec := ciSection(t, mode, version, suppHash)
		if err := m.ApplyPolicy(sec); err != nil {
			t.Fatalf("%s section refused: %v", mode, err)
		}
		r := m.Execute(ctx, command.Command{ID: "ci-" + mode + version, Type: command.ApplyAppControlPolicy,
			Params: map[string]string{"policySha256": sectionHash(sec), "mode": mode}})
		t.Logf("APPLY %s %s: %s %s", mode, version, r.Status, r.Detail)
		if r.Status != command.Succeeded {
			listPolicies(t, m)
			t.Fatalf("apply %s failed: %s", mode, r.Detail)
		}
		listPolicies(t, m)
	}
	waitEvent := func(status events.ResponseStatus) events.Event {
		t.Helper()
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) {
			cursor = m.pollEvents(ctx, cursor)
			for _, e := range rt.Events() {
				if e.Type == events.AppControlEvent && e.ResponseStatus == status && e.File != nil && strings.HasSuffix(strings.ToLower(e.File.Path), "siq-ci-probe.exe") {
					b, _ := json.Marshal(e)
					t.Logf("app_control_event: %s", b)
					return e
				}
			}
			time.Sleep(2 * time.Second)
		}
		dumpRecent(t, m)
		t.Fatalf("no app_control_event %s for the probe within 60s", status)
		return events.Event{}
	}

	// 1. Audit.
	apply(ModeAudit, "10.1.4462.0", "")
	if err := runProbe(); err != nil {
		t.Fatalf("audit mode blocked the probe: %v", err)
	}
	ev := waitEvent(events.RespDetected)
	hash, _ := ev.Raw["sha256_authenticode"].(string)
	hash1, _ := ev.Raw["sha1_authenticode"].(string)
	if hash == "" || hash1 == "" {
		t.Fatalf("3076 without an Authenticode SHA-256: %+v", ev.Raw)
	}

	// 2. Enforce.
	apply(ModeEnforce, "10.1.4463.0", "")
	if err := runProbe(); err == nil {
		t.Fatal("enforce mode did not block the unsigned probe")
	}
	if err := runWhoami(); err != nil {
		t.Fatalf("enforce mode blocked a Microsoft-signed program: %v", err)
	}
	waitEvent(events.RespBlocked)

	// 3. Enforce with the probe allowed by its hash (supplemental policy).
	apply(ModeEnforce, "10.1.4464.0", hash+","+hash1)
	if err := runProbe(); err != nil {
		// Diagnose: a fresh copy has no cached verdict.
		fresh := filepath.Join(probeDir, "siq-ci-probe2.exe")
		copyFile(t, self, fresh)
		_, ferr := exec.Command(fresh, "-test.run=^$").CombinedOutput()
		t.Logf("fresh copy of the probe: %v", ferr)
		dumpRecent(t, m)
		t.Fatalf("the hash allow rules (Authenticode SHA-256 and SHA-1) did not let the probe run: %v", err)
	}

	// 4. Remove.
	r := m.Execute(ctx, command.Command{ID: "ci-remove", Type: command.RemoveAppControlPolicy})
	t.Logf("REMOVE: %s %s", r.Status, r.Detail)
	if r.Status != command.Succeeded {
		t.Fatalf("remove failed: %s", r.Detail)
	}
	listPolicies(t, m)
	if err := runProbe(); err != nil {
		t.Fatalf("the probe is still blocked after removal: %v", err)
	}
	for _, e := range rt.Events() {
		if e.Type == events.AppControlStatus {
			t.Logf("app_control_status: %v", e.Raw)
		}
	}
	if bad := rt.Invalid(); len(bad) > 0 {
		t.Fatalf("invalid events: %v", bad)
	}
}

// ciSection builds the section from the golden server compile with the asked
// version, and optionally a supplemental allowing one Authenticode hash.
func ciSection(t *testing.T, mode, version, suppHash string) json.RawMessage {
	t.Helper()
	name := "golden-enforce-base.xml"
	if mode == ModeAudit {
		name = "golden-audit-base.xml"
	}
	base, err := ParseSiPolicy(golden(t, name), maxBaseXML)
	if err != nil {
		t.Fatal(err)
	}
	base.Version = version
	sec := map[string]interface{}{"enabled": true, "mode": mode, "policy_key": "ci-runner", "policy_version": version, "base_xml": string(base.Marshal())}
	if suppHash != "" {
		supp, err := ParseSiPolicy(golden(t, "golden-supplemental.xml"), maxSuppXML)
		if err != nil {
			t.Fatal(err)
		}
		supp.Version = version
		h256, h1, _ := strings.Cut(suppHash, ",")
		for i := range supp.FileRules {
			switch supp.FileRules[i].ID {
			case "ID_ALLOW_H_FINANCE_TOOL":
				supp.FileRules[i].Hash, supp.FileRules[i].FriendlyName = strings.ToUpper(h256), "ci probe"
			case "ID_ALLOW_H_FINANCE_TOOL_SHA1":
				supp.FileRules[i].Hash, supp.FileRules[i].FriendlyName = strings.ToUpper(h1), "ci probe SHA-1"
			}
		}
		sec["supplemental_xml"] = string(supp.Marshal())
	}
	b, _ := json.Marshal(sec)
	return b
}

func listPolicies(t *testing.T, m *Module) {
	act, err := m.be.Active(context.Background())
	if err != nil {
		t.Logf("listing policies: %v", err)
		return
	}
	for _, a := range act {
		if isOurs(a.ID) || len(act) < 12 {
			t.Logf("  policy %s base %s %q enforced=%v on_disk=%v system=%v", a.ID, a.BaseID, a.Name, a.Enforced, a.OnDisk, a.System)
		}
	}
	t.Logf("  %d policies listed (method %s)", len(act), m.be.Method())
}

func dumpRecent(t *testing.T, m *Module) {
	w, ok := m.src.(*winEvents)
	if !ok {
		return
	}
	xs, err := w.query("*", evtQueryReverse, 6)
	t.Logf("newest CodeIntegrity events (%v):", err)
	for _, x := range xs {
		t.Log(x)
	}
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

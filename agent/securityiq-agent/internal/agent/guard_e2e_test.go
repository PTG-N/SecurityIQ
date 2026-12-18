package agent

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/module"
)

// Lane agentctl: signed SET_SAFE_MODE makes the agent refuse an enforcing
// command and overlays respond's blocklist enforcement; turning it off
// restores both. A protected device (agentctl.protected.devices) refuses
// TERMINATE_PROCESS without guardOverride and accepts it with one.
func TestGuardSafeModeAndProtectedEndToEnd(t *testing.T) {
	cp := newFakeCP(t)
	k := &killer{}
	a, err := New(Config{
		ServerURL: cp.srv.URL, StateDir: t.TempDir(), EnrolmentToken: "single-use-token", RootCAs: cp.rootCAs(),
		Modules: []module.Module{k}, Logger: log.New(io.Discard, "", 0),
		UploadInterval: 50 * time.Millisecond, MaxBackoff: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	cp.waitFor(t, "hello", func() bool { return len(cp.hellos) == 1 })

	// statusOf runs under cp.mu (waitFor holds it while calling cond).
	statusOf := func(id string) (string, string) {
		for _, r := range cp.results {
			if r.CommandID == id {
				return r.Status, r.Detail
			}
		}
		return "", ""
	}
	waitResult := func(id string) (string, string) {
		cp.waitFor(t, "result of "+id, func() bool { s, _ := statusOf(id); return s != "" })
		cp.mu.Lock()
		defer cp.mu.Unlock()
		return statusOf(id)
	}
	term := map[string]string{"pid": "4242", "processName": "evil.exe"}

	cp.push(controlplane.ServerMessage{Policy: cp.signedPolicy("1", map[string]string{"respond": `{"enforce_blocklist":true}`})})
	cp.waitFor(t, "policy ack", func() bool { return len(cp.acks) == 1 })

	cp.push(controlplane.ServerMessage{Command: cp.signedCommand("safe-on", command.SetSafeMode, map[string]string{"state": "on", "reason": "maintenance window"})})
	if s, d := waitResult("safe-on"); s != "COMMAND_STATUS_SUCCEEDED" {
		t.Fatalf("safe-on: %s %s", s, d)
	}
	cp.push(controlplane.ServerMessage{Command: cp.signedCommand("kill-1", command.TerminateProcess, term)})
	if s, d := waitResult("kill-1"); s != "COMMAND_STATUS_REJECTED" || !strings.Contains(d, "safe_mode") {
		t.Fatalf("kill-1 in safe mode: %s %s", s, d)
	}
	k.mu.Lock()
	pol := k.policy
	k.mu.Unlock()
	if !strings.Contains(pol, `"enforce_blocklist":false`) {
		t.Fatalf("respond policy in safe mode: %s", pol)
	}
	cp.push(controlplane.ServerMessage{Command: cp.signedCommand("safe-off", command.SetSafeMode, map[string]string{"state": "off", "reason": "done"})})
	waitResult("safe-off")
	cp.push(controlplane.ServerMessage{Command: cp.signedCommand("kill-2", command.TerminateProcess, term)})
	if s, d := waitResult("kill-2"); s != "COMMAND_STATUS_SUCCEEDED" {
		t.Fatalf("kill-2 after safe mode: %s %s", s, d)
	}
	k.mu.Lock()
	pol = k.policy
	k.mu.Unlock()
	if pol != `{"enforce_blocklist":true}` {
		t.Fatalf("respond policy after safe mode: %s", pol)
	}

	// Protected device.
	protected, _ := json.Marshal(map[string]interface{}{"protected": map[string]interface{}{"devices": []string{a.DeviceID()}}})
	cp.push(controlplane.ServerMessage{Policy: cp.signedPolicy("2", map[string]string{"agentctl": string(protected)})})
	cp.waitFor(t, "policy 2 ack", func() bool { return len(cp.acks) == 2 })
	if len(cp.acks[1].ModuleErrors) != 0 {
		t.Fatalf("policy 2: %+v", cp.acks[1])
	}
	cp.push(controlplane.ServerMessage{Command: cp.signedCommand("kill-3", command.TerminateProcess, term)})
	if s, d := waitResult("kill-3"); s != "COMMAND_STATUS_REJECTED" || !strings.Contains(d, "protected_device") {
		t.Fatalf("kill-3 on a protected device: %s %s", s, d)
	}
	over := map[string]string{"pid": "4242", "processName": "evil.exe", command.GuardOverrideParam: "ovr-1"}
	cp.push(controlplane.ServerMessage{Command: cp.signedCommand("kill-4", command.TerminateProcess, over)})
	if s, d := waitResult("kill-4"); s != "COMMAND_STATUS_SUCCEEDED" {
		t.Fatalf("kill-4 with override: %s %s", s, d)
	}
	// An invalid agentctl section is refused and reported in the ack.
	cp.push(controlplane.ServerMessage{Policy: cp.signedPolicy("3", map[string]string{"agentctl": `{"kill_switches":["everything"]}`})})
	cp.waitFor(t, "policy 3 ack", func() bool { return len(cp.acks) == 3 })
	if cp.acks[2].ModuleErrors["agentctl"] == "" {
		t.Fatalf("invalid agentctl section accepted: %+v", cp.acks[2])
	}
	cp.waitFor(t, "guard events uploaded", func() bool {
		for _, b := range cp.batches {
			for _, e := range b.Events {
				if e.Type == events.AgentHealth && e.Module == "agentctl" && e.Raw["kind"] == "guardrail_refusal" {
					return true
				}
			}
		}
		return false
	})
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run: %v", err)
	}
}

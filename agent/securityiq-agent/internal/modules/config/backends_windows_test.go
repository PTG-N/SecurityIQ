//go:build windows

package config

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/cfgfacts"
	"github.com/securityiq/agent/internal/collect"
	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// liveWindows: these tests change real settings and put them back. They run
// only on a disposable CI VM (GITHUB_ACTIONS=true) as administrator, or when
// SIQ_CFG_LIVE=1 is set explicitly.
func liveWindows(t *testing.T) {
	t.Helper()
	if os.Getenv("GITHUB_ACTIONS") != "true" && os.Getenv("SIQ_CFG_LIVE") != "1" {
		t.Skip("changes real settings: runs only on a CI VM or with SIQ_CFG_LIVE=1")
	}
	if _, err := cfgfacts.ReadAuditBaseline(); err != nil {
		t.Skipf("not administrator: %v", err)
	}
}

// Every Windows backend: read, apply, in target, restore, read back equal.
func TestWindowsBackendsRoundTrip(t *testing.T) {
	liveWindows(t)
	ctx := context.Background()
	params := map[string]Params{
		"win.screen_lock.timeout":     {"seconds": 600},
		"win.account_policy.password": {"min_length": 12, "history": 10, "max_age_days": 0},
		"win.account_policy.lockout":  {"threshold": 10, "duration_minutes": 15, "window_minutes": 15},
	}
	for id, b := range platformBackends() {
		t.Run(id, func(t *testing.T) {
			if err := b.Applicable(ctx); err != nil {
				t.Skipf("not applicable here: %v", err)
			}
			p := params[id]
			prev, err := b.Read(ctx)
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			if err := b.Safe(ctx, p); err != nil {
				t.Skipf("refused as unsafe on this VM: %v", err)
			}
			if err := b.Apply(ctx, p); err != nil {
				t.Fatalf("apply: %v", err)
			}
			cur, err := b.Read(ctx)
			if err != nil || !b.InTarget(cur, p) {
				_ = b.Restore(ctx, prev)
				t.Fatalf("not in target after apply: %s (%v)", cur, err)
			}
			if err := b.Restore(ctx, prev); err != nil {
				t.Fatalf("restore: %v", err)
			}
			back, err := b.Read(ctx)
			if err != nil || !jsonEqual(back, prev) {
				t.Fatalf("after restore %s, before %s (%v)", back, prev, err)
			}
			t.Logf("%s: before %s, applied %s, restored", id, prev, cur)
		})
	}
}

// The module end to end on Windows: real backends, real fact tables, the real
// posture rules as verification, then REVERT_CONFIG.
func TestWindowsModuleApplyVerifyRevert(t *testing.T) {
	liveWindows(t)
	rt := &moduletest.Runtime{Device: "DEV-WIN", Dir: t.TempDir(), Module: "config"}
	m := &Module{Bundle: loadBundle, Collect: collect.SweepTables, VerifyTries: 3, VerifyDelay: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx, rt); err != nil {
		t.Fatal(err)
	}
	ids := []string{"win.smb1.disabled=enforce_once", "win.screen_lock.timeout=enforce_once,seconds:600",
		"win.audit_policy.baseline=enforce_once", "win.guest.disabled=enforce_once", "win.bitlocker.status=audit"}
	r := m.Execute(ctx, command.Command{ID: "win-live-1", Type: command.ApplyConfigBaseline, DeviceID: "DEV-WIN",
		Params: map[string]string{"items": strings.Join(ids, ";")}})
	for _, it := range r.Output["items"].([]ItemResult) {
		t.Logf("apply %s: %s (post-check %s) %s", it.ID, it.Outcome, it.PostCheck, it.Reason)
		if it.ID != "win.bitlocker.status" && it.Outcome != OutApplied && it.Outcome != OutCompliant {
			t.Errorf("%s: %s %s", it.ID, it.Outcome, it.Reason)
		}
	}
	rv := m.Execute(ctx, command.Command{ID: "win-live-2", Type: command.RevertConfig, DeviceID: "DEV-WIN"})
	for _, it := range rv.Output["items"].([]ItemResult) {
		t.Logf("revert %s: %s %s", it.ID, it.Outcome, it.Reason)
		if it.Outcome == OutFailed {
			t.Errorf("revert %s: %s", it.ID, it.Reason)
		}
	}
	if bad := rt.Invalid(); len(bad) > 0 {
		t.Fatalf("invalid events: %v", bad)
	}
}

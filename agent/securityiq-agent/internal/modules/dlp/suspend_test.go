package dlp

import (
	"context"
	"testing"

	"github.com/securityiq/agent/internal/command"
)

// Lane agentctl: a suspended module is not armed; resuming re-arms the same
// APPLY_DLP_POLICY record.
func TestSuspendEnforcementDisarms(t *testing.T) {
	sec := section(t.TempDir(), ActionBlock)
	m, _, _, _ := setup(t, sec)
	sha := sectionSHA256([]byte(sec))
	if r := m.Execute(context.Background(), command.Command{ID: "c1", Type: command.ApplyDLPPolicy, Params: map[string]string{"policySha256": sha}}); r.Status != command.Succeeded {
		t.Fatal(r)
	}
	if err := m.SuspendEnforcement(true, "kill_switch"); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	armed := m.armedLocked()
	m.mu.Unlock()
	if armed {
		t.Fatal("armed while suspended")
	}
	_ = m.SuspendEnforcement(false, "")
	m.mu.Lock()
	armed = m.armedLocked()
	m.mu.Unlock()
	if !armed {
		t.Fatal("not armed again after resume")
	}
}

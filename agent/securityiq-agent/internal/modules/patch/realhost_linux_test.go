package patch

import (
	"context"
	"os"
	"testing"

	"github.com/securityiq/agent/internal/modules/patch/runner"
)

// TestRealHostAssess runs the read-only assessment against this machine's
// package manager. Opt-in: PATCH_REAL_HOST=1 go test -run RealHost ./...
// It never installs: only Assess and RebootPending are called.
func TestRealHostAssess(t *testing.T) {
	if os.Getenv("PATCH_REAL_HOST") == "" {
		t.Skip("set PATCH_REAL_HOST=1 to assess this host")
	}
	p, err := pick(platformProviders(runner.Exec{}, t.TempDir()))
	if err != nil {
		t.Skip(err)
	}
	ups, err := p.Assess(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	checkIDs(t, ups)
	pending, perr := p.RebootPending(context.Background())
	t.Logf("%s: %d missing updates, reboot pending=%v (%v)", p.Name(), len(ups), pending, perr)
	for i, u := range ups {
		if i < 20 {
			t.Logf("  %s %s %s", u.ID, u.Classification, u.Severity)
		}
	}
}

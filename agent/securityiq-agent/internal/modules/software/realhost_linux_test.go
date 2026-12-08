package software

import (
	"context"
	"os"
	"testing"

	"github.com/securityiq/agent/internal/modules/patch/runner"
)

// TestRealHostList lists this machine's packages (read-only). Opt-in:
// SOFTWARE_REAL_HOST=1 go test -run RealHost ./...
func TestRealHostList(t *testing.T) {
	if os.Getenv("SOFTWARE_REAL_HOST") == "" {
		t.Skip("set SOFTWARE_REAL_HOST=1 to list this host's software")
	}
	p, err := pick(platformProviders(runner.Exec{}))
	if err != nil {
		t.Skip(err)
	}
	items, err := p.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(items) == 0 {
		t.Fatal("no items")
	}
	t.Logf("%s: %d items, first %+v", p.Name(), len(items), items[0])
}

//go:build darwin

package config

import (
	"context"
	"testing"
)

// Read side only: changing these needs root, and the macOS CI job runs as a
// normal user. Logs what it read as evidence the probes parse.
func TestDarwinBackendsRead(t *testing.T) {
	ctx := context.Background()
	for id, b := range platformBackends() {
		if err := b.Applicable(ctx); err != nil {
			t.Logf("%s: not applicable: %v", id, err)
			continue
		}
		cur, err := b.Read(ctx)
		if err != nil {
			t.Errorf("%s: read: %v", id, err)
			continue
		}
		t.Logf("%s: %s (in target: %v)", id, cur, b.InTarget(cur, nil))
	}
}

//go:build windows && (amd64 || arm64)

package respond

import (
	"testing"

	"github.com/securityiq/agent/internal/sensors/etw/wfp"
)

// The layouts themselves are tested in internal/sensors/etw/wfp on every
// runner; this only checks the engine is built against them.
func TestWFPStructLayout(t *testing.T) {
	if !wfpSupported || !wfp.Is64 {
		t.Fatal("WFP not built on a 64-bit target")
	}
}

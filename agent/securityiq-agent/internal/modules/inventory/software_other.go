//go:build !linux && !darwin && !windows

package inventory

import (
	"context"
	"runtime"

	"github.com/securityiq/agent/internal/modules/patch/runner"
)

func platformSoftware(context.Context, runner.Runner) SoftwareInventory {
	return SoftwareInventory{Errors: []string{"software inventory is not implemented on " + runtime.GOOS}}
}

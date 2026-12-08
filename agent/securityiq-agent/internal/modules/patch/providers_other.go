//go:build !linux && !windows && !darwin

package patch

import "github.com/securityiq/agent/internal/modules/patch/runner"

// platformProviders: none on other platforms; Supported reports why.
func platformProviders(runner.Runner, string) []Provider { return nil }

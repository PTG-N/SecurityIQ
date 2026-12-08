//go:build !linux && !windows && !darwin

package software

import "github.com/securityiq/agent/internal/modules/patch/runner"

func platformProviders(runner.Runner) []Provider { return nil }

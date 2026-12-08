package software

import "github.com/securityiq/agent/internal/modules/patch/runner"

// platformProviders: system_profiler applications.
func platformProviders(r runner.Runner) []Provider {
	return []Provider{&SystemProfiler{Run: r}}
}

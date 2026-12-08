package patch

import "github.com/securityiq/agent/internal/modules/patch/runner"

// platformProviders: the Windows Update Agent.
func platformProviders(r runner.Runner, dir string) []Provider {
	return []Provider{&WUA{Run: r, Dir: dir}}
}

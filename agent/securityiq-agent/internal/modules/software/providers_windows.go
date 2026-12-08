package software

import "github.com/securityiq/agent/internal/modules/patch/runner"

// platformProviders: the Uninstall registry keys.
func platformProviders(r runner.Runner) []Provider {
	return []Provider{&Registry{Run: r}}
}

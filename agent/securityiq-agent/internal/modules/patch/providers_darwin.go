package patch

import "github.com/securityiq/agent/internal/modules/patch/runner"

// platformProviders: Apple softwareupdate.
func platformProviders(r runner.Runner, _ string) []Provider {
	return []Provider{&SoftwareUpdate{Run: r}}
}

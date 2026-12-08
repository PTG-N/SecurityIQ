package software

import "github.com/securityiq/agent/internal/modules/patch/runner"

// platformProviders: dpkg (Debian/Ubuntu) first, then rpm.
func platformProviders(r runner.Runner) []Provider {
	return []Provider{&Dpkg{Run: r}, &Rpm{Run: r}}
}

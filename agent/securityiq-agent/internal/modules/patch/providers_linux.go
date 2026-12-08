package patch

import "github.com/securityiq/agent/internal/modules/patch/runner"

// platformProviders: apt first (Debian/Ubuntu), then dnf (RHEL/Fedora).
func platformProviders(r runner.Runner, _ string) []Provider {
	return []Provider{&Apt{Run: r}, &Dnf{Run: r}}
}

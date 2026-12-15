//go:build devctlfixture

package devicecontrol

// Builds with -tags devctlfixture (the local-pilot e2e only) may read
// devices from SECURITYIQ_DEVCTL_FIXTURE instead of the operating system.
func init() {
	fixtureBackend = func(dir string) backend { return newFixture(dir) }
}

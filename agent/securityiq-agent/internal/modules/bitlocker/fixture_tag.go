//go:build bitlockerfixture

package bitlocker

// Builds with -tags bitlockerfixture (the local-pilot e2e only) may use the
// file-backed fixture named by SECURITYIQ_BITLOCKER_FIXTURE instead of
// Windows.
func init() {
	fixtureBackend = func(dir string) backend { return newFixture(dir) }
}

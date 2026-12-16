//go:build assistfixture

package assist

// Builds with -tags assistfixture (the local-pilot e2e only) may use the
// file-driven fake desktop in SECURITYIQ_ASSIST_FIXTURE instead of a real
// user session.
func init() {
	fixtureDesktop = func(dir string) Desktop { return newFixture(dir) }
}

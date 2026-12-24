//go:build appctlfixture

package appcontrol

// Builds with -tags appctlfixture (the local-pilot e2e only) may use the
// file-backed fixture named by SECURITYIQ_APPCTL_FIXTURE instead of Windows.
func init() {
	fixtureBackend = func(dir string) (backend, eventSource) {
		f := newFixture(dir)
		return f, f
	}
}

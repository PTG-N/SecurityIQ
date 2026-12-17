//go:build containersfixture

package containers

import "os"

// Builds with -tags containersfixture (the local-pilot e2e only) read the
// image stores below SECURITYIQ_CONTAINERS_FIXTURE instead of "/".
func init() {
	fixtureRoot = func() string { return os.Getenv("SECURITYIQ_CONTAINERS_FIXTURE") }
}

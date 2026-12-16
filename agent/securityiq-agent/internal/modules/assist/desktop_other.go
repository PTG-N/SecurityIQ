//go:build !windows

package assist

// platformDesktop: no desktop capture on macOS and Linux
// (REMOTE-ASSISTANCE.md 8.2, 8.3).
func platformDesktop() Desktop { return nil }

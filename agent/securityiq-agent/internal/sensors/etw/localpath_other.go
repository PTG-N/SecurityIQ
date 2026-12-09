//go:build !windows

package etw

// CheckLocalVolume has nothing to add outside Windows: CheckLocalAbs
// already refuses network path syntax, and network mounts on Unix are
// ordinary directories that the respond module's no-follow walk treats
// like any other.
func CheckLocalVolume(p string) error { return nil }

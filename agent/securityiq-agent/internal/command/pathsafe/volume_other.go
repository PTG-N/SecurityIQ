//go:build !windows

package pathsafe

func checkVolume(string) error { return nil }

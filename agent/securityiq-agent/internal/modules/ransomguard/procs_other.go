//go:build !windows && !linux

package ransomguard

func snapshotProcs() []proc         { return nil }
func lookupProc(int64) (proc, bool) { return proc{}, false }

//go:build !windows

package prevent

// driveIsFixed: there are no drive types outside Windows; every local
// absolute path qualifies.
func driveIsFixed(string) bool { return true }

//go:build !windows

package prevent

// driveIsRemote: drive letters exist only on Windows.
func driveIsRemote(string) bool { return false }

// driveIsFixed: there are no drive types outside Windows; every local
// absolute path qualifies.
func driveIsFixed(string) bool { return true }

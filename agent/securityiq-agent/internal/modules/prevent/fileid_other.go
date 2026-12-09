//go:build !linux && !darwin && !windows

package prevent

import "os"

// fileIdentity: unsupported here, so nothing is cached.
func fileIdentity(*os.File, os.FileInfo) (fileID, bool) { return fileID{}, false }

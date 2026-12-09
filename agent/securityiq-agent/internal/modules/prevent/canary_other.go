//go:build !windows

package prevent

import "path/filepath"

// defaultCanaryFolders is the single fixed folder on Linux and macOS.
func defaultCanaryFolders() []string { return []string{CanaryFolderUnix} }

func canaryFolderIn(root string) string { return filepath.Join(root, canaryFolderNameUnix) }

// hideCanaryFolder: the leading-dot name (extra roots) or the location under
// /var/lib already keeps the folder out of users' view.
func hideCanaryFolder(string) error { return nil }

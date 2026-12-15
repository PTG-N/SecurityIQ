//go:build !windows

package helper

import "errors"

// NewPlatformUI: screen capture and the consent prompt exist only on
// Windows (REMOTE-ASSISTANCE.md 8.2 and 8.3).
func NewPlatformUI() (UI, error) {
	return nil, errors.New("remote assistance is not supported on this operating system")
}

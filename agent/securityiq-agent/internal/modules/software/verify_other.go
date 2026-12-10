//go:build !windows

package software

import (
	"errors"

	"github.com/securityiq/agent/internal/modules/patch/lockedfile"
)

// platformChecker refuses: packages are only verified (and installed) on
// Windows.
type platformChecker struct{}

func (platformChecker) Signature(*lockedfile.File) (PackageSignature, error) {
	return PackageSignature{}, errors.New("package signatures can only be verified on windows")
}

func (platformChecker) MSIProperties(*lockedfile.File) (MSIProperties, error) {
	return MSIProperties{}, errors.New("MSI packages can only be read on windows")
}

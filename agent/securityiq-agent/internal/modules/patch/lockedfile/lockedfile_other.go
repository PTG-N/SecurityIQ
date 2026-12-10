//go:build !unix && !windows

package lockedfile

import (
	"errors"
	"os"
)

func open(string) (*os.File, string, error) {
	return nil, "", errors.New("lockedfile is not supported on this platform")
}

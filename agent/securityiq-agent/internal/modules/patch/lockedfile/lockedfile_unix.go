//go:build unix

package lockedfile

import (
	"os"
	"syscall"
)

func open(path string) (*os.File, string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, "", err
	}
	return f, path, nil
}

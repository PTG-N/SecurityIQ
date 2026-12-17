//go:build !linux

package containers

import "errors"

func supported() error {
	return errors.New("container image stores are read on Linux only")
}

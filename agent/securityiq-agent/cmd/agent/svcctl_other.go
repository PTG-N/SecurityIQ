//go:build !linux && !darwin && !windows

package main

import "errors"

func newServiceControl() (serviceControl, error) {
	return nil, errors.New("apply-update is not supported on this platform")
}

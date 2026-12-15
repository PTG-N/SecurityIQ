//go:build !linux && !windows && !darwin

package devicecontrol

import (
	"context"
	"errors"
)

func platformSupported() error {
	return errors.New("device control is implemented for Windows, Linux and macOS only")
}
func platformName() string { return "other" }

type noBackend struct{}

func newPlatformBackend() backend { return noBackend{} }

func (noBackend) Name() string                           { return "none" }
func (noBackend) List(context.Context) ([]Device, error) { return nil, errUnsupported }
func (noBackend) ApplyGlobal(context.Context, Global, *Record) error {
	return errUnsupported
}
func (noBackend) Enforce(context.Context, Device, string, string, *Record) (string, error) {
	return "", errUnsupported
}
func (noBackend) Release(context.Context, string, *Record) error { return nil }
func (noBackend) RemoveGlobal(context.Context, *Record) error    { return nil }
func (noBackend) ConsoleUser() string                            { return "" }

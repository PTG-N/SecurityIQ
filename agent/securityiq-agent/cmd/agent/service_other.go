//go:build !windows

package main

import "context"

// runIfService is a no-op outside Windows: systemd and launchd run `serve`
// as an ordinary process and stop it with SIGTERM.
func runIfService(string, func(context.Context) error) (bool, error) { return false, nil }

//go:build !linux

package main

// notifyReady is a no-op outside Linux (launchd and the Windows service
// manager have their own start signals).
func notifyReady() {}

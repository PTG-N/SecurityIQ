//go:build !(amd64 || arm64)

package wfp

// Is64 is false on 32-bit targets: the Go structures in types.go do not
// match the 32-bit Windows layout of FWP_VALUE0 users, so callers must not
// pass them to fwpuclnt.dll there.
const Is64 = false

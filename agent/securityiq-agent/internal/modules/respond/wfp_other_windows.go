//go:build windows && !(amd64 || arm64)

package respond

import (
	"errors"
	"net/netip"
)

// The WFP engine is built for 64-bit Windows only (see wfp_windows.go). On
// 32-bit Windows isolation uses the netsh fallback and reports degraded.
const wfpSupported = false

func openWFPEngine() (wfpEngine, error) {
	return nil, errors.New("WFP isolation is only built for 64-bit Windows")
}

func systemDNSResolvers() ([]netip.Addr, error) { return nil, errors.New("unsupported") }

func agentAppID() ([]byte, error) { return nil, errors.New("unsupported") }

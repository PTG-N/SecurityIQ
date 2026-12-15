//go:build !linux && !darwin && !windows

package webfilter

import (
	"context"
	"errors"
	"net/netip"
)

func applySystemDNS(context.Context, netip.AddrPort, string) (string, error) {
	return "", errors.New("pointing the OS at the web filter is not implemented on this platform")
}

func removeSystemDNS(context.Context, string) (string, error) {
	return "", errors.New("not implemented on this platform")
}

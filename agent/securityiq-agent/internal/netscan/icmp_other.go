//go:build !linux

package netscan

import (
	"net/netip"
	"time"
)

// Unprivileged ICMP is implemented for Linux ping sockets only; elsewhere
// discovery uses TCP alone.
func icmpAvailable() bool { return false }

func icmpEcho(netip.Addr, time.Duration) bool { return false }

package agentrt

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// ControlPlaneCacheFor is how long resolved control-plane addresses are
// reused before the next lookup.
const ControlPlaneCacheFor = 5 * time.Minute

// ControlPlaneResolver implements module.ControlPlaneEndpoints for one
// server URL. Safe for concurrent use.
type ControlPlaneResolver struct {
	host string
	port uint16
	ip   netip.Addr // set when the URL's host is an IP literal

	// Lookup resolves a host name; nil means net.DefaultResolver, the
	// resolver the agent's transport dials with. Now is for tests.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	Now    func() time.Time

	mu     sync.Mutex
	cached []netip.AddrPort
	at     time.Time
}

// NewControlPlaneResolver parses an https:// server URL. Anything else is
// refused (the agent only ever talks https).
func NewControlPlaneResolver(serverURL string) (*ControlPlaneResolver, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return nil, fmt.Errorf("control-plane URL: %w", err)
	}
	if u.Scheme != "https" || u.Hostname() == "" {
		return nil, fmt.Errorf("control-plane URL %q: want https://host[:port]", serverURL)
	}
	port := uint64(443)
	if p := u.Port(); p != "" {
		if port, err = strconv.ParseUint(p, 10, 16); err != nil || port == 0 {
			return nil, fmt.Errorf("control-plane URL %q: bad port", serverURL)
		}
	}
	r := &ControlPlaneResolver{host: u.Hostname(), port: uint16(port)}
	if ip, err := netip.ParseAddr(r.host); err == nil {
		r.ip = ip.Unmap()
	}
	return r, nil
}

// Endpoints returns the control plane's addresses with the URL's port.
func (r *ControlPlaneResolver) Endpoints(ctx context.Context) ([]netip.AddrPort, error) {
	if r.ip.IsValid() {
		return []netip.AddrPort{netip.AddrPortFrom(r.ip, r.port)}, nil
	}
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	r.mu.Lock()
	if r.cached != nil && now().Sub(r.at) < ControlPlaneCacheFor {
		out := append([]netip.AddrPort(nil), r.cached...)
		r.mu.Unlock()
		return out, nil
	}
	r.mu.Unlock()

	lookup := r.Lookup
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	addrs, err := lookup(ctx, r.host)
	if err != nil {
		return nil, fmt.Errorf("resolving the control plane %s: %w", r.host, err)
	}
	seen := map[netip.Addr]bool{}
	var out []netip.AddrPort
	for _, a := range addrs {
		a = a.Unmap()
		if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, netip.AddrPortFrom(a, r.port))
	}
	if len(out) == 0 {
		return nil, errors.New("resolving the control plane " + r.host + ": no usable address")
	}
	r.mu.Lock()
	r.cached, r.at = out, now()
	r.mu.Unlock()
	return append([]netip.AddrPort(nil), out...), nil
}

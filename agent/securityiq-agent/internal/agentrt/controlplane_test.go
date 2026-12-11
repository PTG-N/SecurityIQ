package agentrt

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/module"
)

func TestControlPlaneResolverURLs(t *testing.T) {
	for in, want := range map[string]string{
		"https://10.0.0.5:8443":  "10.0.0.5:8443",
		"https://10.0.0.5":       "10.0.0.5:443",
		"https://[2001:db8::1]/": "[2001:db8::1]:443",
	} {
		r, err := NewControlPlaneResolver(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		r.Lookup = func(context.Context, string) ([]netip.Addr, error) {
			t.Fatal("IP literal must not be looked up")
			return nil, nil
		}
		eps, err := r.Endpoints(context.Background())
		if err != nil || len(eps) != 1 || eps[0].String() != want {
			t.Fatalf("%s: %v %v, want %s", in, eps, err, want)
		}
	}
	for _, bad := range []string{"", "http://x", "https://", "https://x:0", "https://x:99999", "ftp://x", "::"} {
		if _, err := NewControlPlaneResolver(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestControlPlaneResolverNameCacheAndFailClosed(t *testing.T) {
	r, err := NewControlPlaneResolver("https://siq.example.com:9443/api")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	r.Now = func() time.Time { return now }
	calls := 0
	answer := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("::ffff:192.0.2.1"),
		netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("224.0.0.1"), netip.MustParseAddr("2001:db8::2")}
	var lookupErr error
	r.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		calls++
		if host != "siq.example.com" {
			t.Fatalf("looked up %q", host)
		}
		return answer, lookupErr
	}
	eps, err := r.Endpoints(context.Background())
	if err != nil || len(eps) != 2 || eps[0].String() != "192.0.2.1:9443" || eps[1].String() != "[2001:db8::2]:9443" {
		t.Fatalf("endpoints %v %v", eps, err)
	}
	_, _ = r.Endpoints(context.Background())
	if calls != 1 {
		t.Fatalf("%d lookups within the cache period", calls)
	}
	now = now.Add(ControlPlaneCacheFor)
	lookupErr = errors.New("no such host")
	if eps, err := r.Endpoints(context.Background()); err == nil || eps != nil {
		t.Fatal("failed lookup must be an error, not stale or empty addresses")
	}
	lookupErr, answer = nil, []netip.Addr{netip.MustParseAddr("0.0.0.0")}
	if _, err := r.Endpoints(context.Background()); err == nil {
		t.Fatal("only unusable addresses must be an error")
	}
}

func TestRuntimeControlPlaneEndpointsFailsClosed(t *testing.T) {
	h := host(t, 1)
	rt := h.ForModule(named("respond"))
	cp, ok := rt.(module.ControlPlaneEndpoints)
	if !ok {
		t.Fatal("runtime does not offer module.ControlPlaneEndpoints")
	}
	if eps, err := cp.ControlPlaneEndpoints(context.Background()); err == nil || eps != nil {
		t.Fatal("no endpoint source must refuse")
	}
	want := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:443")}
	h.ControlPlane = func(context.Context) ([]netip.AddrPort, error) { return want, nil }
	if eps, err := cp.ControlPlaneEndpoints(context.Background()); err != nil || len(eps) != 1 || eps[0] != want[0] {
		t.Fatalf("got %v %v", eps, err)
	}
}

func TestRuntimeLocalQuarantineFailsClosedAndStampsCaller(t *testing.T) {
	h := host(t, 1)
	rt := h.ForModule(named("prevent"))
	lq, ok := rt.(module.LocalQuarantine)
	if !ok {
		t.Fatal("runtime does not offer module.LocalQuarantine")
	}
	d := module.Detection{Name: "x", Severity: "high"}
	if _, err := lq.QuarantineDetected(context.Background(), "/tmp/x", strings.Repeat("a", 64), d); !errors.Is(err, module.ErrNoQuarantine) {
		t.Fatalf("no route must refuse: %v", err)
	}
	var caller string
	h.Quarantine = func(_ context.Context, c, _, _ string, _ module.Detection) (string, error) {
		caller = c
		return "q1", nil
	}
	if id, err := lq.QuarantineDetected(context.Background(), "/tmp/x", strings.Repeat("a", 64), d); err != nil || id != "q1" || caller != "prevent" {
		t.Fatalf("id=%q err=%v caller=%q", id, err, caller)
	}
}

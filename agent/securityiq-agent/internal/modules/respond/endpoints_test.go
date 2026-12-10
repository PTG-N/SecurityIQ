package respond

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/module"
	"github.com/securityiq/agent/internal/module/moduletest"
)

// cpRuntime is moduletest.Runtime plus the proposed ControlPlaneEndpoints
// capability (docs/agent/proposals/windows-control-plane-endpoint.md).
type cpRuntime struct {
	*moduletest.Runtime
	mu  sync.Mutex
	eps []netip.AddrPort
	err error
}

func (r *cpRuntime) ControlPlaneEndpoints(context.Context) ([]netip.AddrPort, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]netip.AddrPort(nil), r.eps...), r.err
}

func (r *cpRuntime) set(eps []netip.AddrPort, err error) {
	r.mu.Lock()
	r.eps, r.err = eps, err
	r.mu.Unlock()
}

// epResponder records the endpoints it was given before each Isolate.
type epResponder struct {
	fakeResponder
	emu   sync.Mutex
	given [][]netip.AddrPort
	isos  int
}

func (e *epResponder) SetAgentEndpoints(eps []netip.AddrPort) {
	e.emu.Lock()
	e.given = append(e.given, eps)
	e.emu.Unlock()
}

func (e *epResponder) Isolate(ctx context.Context, allow []netip.Prefix) error {
	e.emu.Lock()
	e.isos++
	e.emu.Unlock()
	return e.fakeResponder.Isolate(ctx, allow)
}

func (e *epResponder) last() ([]netip.AddrPort, int) {
	e.emu.Lock()
	defer e.emu.Unlock()
	if len(e.given) == 0 {
		return nil, e.isos
	}
	return e.given[len(e.given)-1], e.isos
}

func startEP(t *testing.T, rt module.Runtime, r *epResponder, policy string) *Module {
	t.Helper()
	r.watchFeed = make(chan ProcInfo, 1)
	m := newWith(func(module.Runtime) (Responder, error) { return r, nil })
	m.isoRefresh = 0 // driven by hand
	if err := m.Start(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Stop(context.Background()) })
	if err := m.ApplyPolicy(json.RawMessage(policy)); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestAgentPermitEndpointsFromRuntime: with allow_agent on, the module
// passes the runtime's control-plane endpoints to the responder, refreshes
// them while isolated, and keeps the last known ones when a lookup fails.
func TestAgentPermitEndpointsFromRuntime(t *testing.T) {
	rt := &cpRuntime{Runtime: &moduletest.Runtime{Dir: t.TempDir(), Module: Name}, eps: testEndpoints}
	r := &epResponder{}
	m := startEP(t, rt, r, `{"allow_hosts":["10.1.1.1"],"isolation":{"allow_agent":true}}`)
	res := m.Execute(context.Background(), cmd(command.IsolateEndpoint, nil))
	if res.Status != command.Succeeded || res.Output["agentPermit"] != "control_plane" {
		t.Fatalf("%+v", res)
	}
	if got, n := r.last(); n != 1 || !slices.Equal(got, testEndpoints) {
		t.Fatalf("endpoints %v after %d isolates", got, n)
	}
	// Unchanged: no re-apply.
	m.refreshIsolation(context.Background())
	if _, n := r.last(); n != 1 {
		t.Fatalf("re-applied without a change (%d)", n)
	}
	// Lookup failure: keep the last applied permit, do nothing.
	rt.set(nil, errors.New("dns down"))
	m.refreshIsolation(context.Background())
	if _, n := r.last(); n != 1 {
		t.Fatalf("re-applied after a failed lookup (%d)", n)
	}
	// The control plane moved: the isolation is re-applied for the new one.
	moved := []netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:443")}
	rt.set(moved, nil)
	m.refreshIsolation(context.Background())
	if got, n := r.last(); n != 2 || !slices.Equal(got, moved) {
		t.Fatalf("refresh gave %v after %d isolates", got, n)
	}
	var refreshed bool
	for _, ev := range checkEvents(t, rt.Runtime) {
		if ev.Raw["trigger"] == "isolation_refresh" && ev.Raw["agent_endpoints"] == "198.51.100.7:443" {
			refreshed = true
		}
	}
	if !refreshed {
		t.Fatal("no isolation_refresh event")
	}
	// Released: nothing to refresh.
	if res := m.Execute(context.Background(), cmd(command.ReleaseIsolation, nil)); res.Status != command.Succeeded {
		t.Fatalf("%+v", res)
	}
	rt.set(testEndpoints, nil)
	m.refreshIsolation(context.Background())
	if _, n := r.last(); n != 2 {
		t.Fatal("refreshed a released isolation")
	}
}

// TestAgentPermitWithoutCapability: today's runtime has no endpoint
// capability, so even with allow_agent on the responder gets no endpoints
// (no agent permit) and the result says so.
func TestAgentPermitWithoutCapability(t *testing.T) {
	rt := &moduletest.Runtime{Dir: t.TempDir(), Module: Name}
	r := &epResponder{}
	m := startEP(t, rt, r, `{"allow_hosts":["10.1.1.1"],"isolation":{"allow_agent":true}}`)
	res := m.Execute(context.Background(), cmd(command.IsolateEndpoint, nil))
	if res.Status != command.Succeeded || res.Output["agentPermit"] != "unavailable" {
		t.Fatalf("%+v", res)
	}
	if got, n := r.last(); n != 1 || len(got) != 0 {
		t.Fatalf("endpoints %v", got)
	}
	// Default policy: the permit is off and the runtime is not asked.
	rt2 := &cpRuntime{Runtime: &moduletest.Runtime{Dir: t.TempDir(), Module: Name}, eps: testEndpoints}
	r2 := &epResponder{}
	m2 := startEP(t, rt2, r2, `{"allow_hosts":["10.1.1.1"]}`)
	res = m2.Execute(context.Background(), cmd(command.IsolateEndpoint, nil))
	if res.Status != command.Succeeded || res.Output["agentPermit"] != "off" {
		t.Fatalf("%+v", res)
	}
	if got, _ := r2.last(); len(got) != 0 {
		t.Fatalf("endpoints %v with allow_agent off", got)
	}
	// Endpoints that would widen the permit are refused as a whole.
	rt2.set([]netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:443")}, nil)
	if eps, st := m2.agentEndpoints(context.Background(), agentOpts()); st != "unavailable" || eps != nil {
		t.Fatalf("%v %s", eps, st)
	}
}

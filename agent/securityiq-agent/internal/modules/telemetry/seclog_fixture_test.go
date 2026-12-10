package telemetry

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/sensors/etw"
)

// Records shaped exactly like the ones the Windows VM wrote on 10 Dec 2026
// (EvtRender XML of the Security channel): the live test's failed network
// logon of a non-existent account through LogonUserW (Advapi, Negotiate,
// TargetUserSid S-1-0-0, IpAddress "-"), a type-3 logon and its logoff.

func vmRecord(t *testing.T, name string) etw.SecEvent {
	t.Helper()
	b, err := os.ReadFile("../../sensors/etw/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	e, err := etw.ParseSecEvent(string(b))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return e
}

func TestSecLogonVMFailedLogonOfUnknownUser(t *testing.T) {
	rec := vmRecord(t, "sec4625-vm-nouser.xml")
	for _, full := range []bool{true, false} {
		m := newSecLogonMapper(full)
		now := time.Now()
		e, why := m.MapWhy(rec, now)
		if why != "" {
			t.Fatalf("full=%v: 4625 of an unknown user dropped: %s", full, why)
		}
		if e.Type != events.Logon || e.Raw["outcome"] != "failure" || e.Raw["failure_reason"] != "unknown_user" ||
			e.User != `PMF-SYS194-6000\siq-test-nouser-162621` || e.Raw["user_sid"] != "S-1-0-0" ||
			e.Raw["logon_type"] != "network" || e.Raw["auth_package"] != "Negotiate" || e.Raw["logon_process"] != "Advapi" ||
			e.Network != nil || !strings.HasSuffix(e.Raw["process_path"].(string), `telemetry.test.exe`) {
			t.Fatalf("full=%v: %+v", full, e)
		}
		if !strings.HasSuffix(strings.ToLower(e.User), "siq-test-nouser-162621") {
			t.Fatal("live-test match on the user would fail")
		}
		if err := finish(e).Validate(); err != nil {
			t.Fatal(err)
		}
		// The same failure again within the window is counted, not repeated.
		if _, why := m.MapWhy(rec, now.Add(time.Second)); why != dropFailureRepeat {
			t.Fatalf("repeat: %q", why)
		}
		// Another unknown name is a new signal (password spraying).
		other := rec
		other.User = "siq-test-nouser-162622"
		if _, why := m.MapWhy(other, now.Add(time.Second)); why != "" {
			t.Fatalf("second unknown user dropped: %s", why)
		}
		// An anonymous failed logon is still a failed logon.
		anon := rec
		anon.User, anon.Domain = "ANONYMOUS LOGON", "NT AUTHORITY"
		if _, why := m.MapWhy(anon, now); why != "" {
			t.Fatalf("anonymous failure dropped: %s", why)
		}
	}
}

func TestSecLogonVMNetworkLogonAndLogoff(t *testing.T) {
	on, off := vmRecord(t, "sec4624-vm-network.xml"), vmRecord(t, "sec4634-vm-network.xml")
	if on.IP != "" || on.Port != 0 || on.LogonType != 3 || on.Elevated || on.LogonID != "0x4a1f2c0" || off.LogonID != on.LogonID {
		t.Fatalf("parse: %+v / %+v", on, off)
	}
	m := newSecLogonMapper(true)
	now := time.Now()
	e, why := m.MapWhy(on, now)
	if why != "" || e.Type != events.Logon || e.Raw["outcome"] != "success" || e.Network != nil || e.User != `PMF-SYS194-6000\Test` {
		t.Fatalf("%q %+v", why, e)
	}
	if err := finish(e).Validate(); err != nil {
		t.Fatal(err)
	}
	// Network logons are de-duplicated and not tracked for logoff.
	if _, why := m.MapWhy(on, now.Add(time.Second)); why != dropNetworkRepeat {
		t.Fatalf("repeat: %q", why)
	}
	if _, why := m.MapWhy(off, now); why != dropLogoffUnknown {
		t.Fatalf("logoff: %q", why)
	}
	// Failures-only mode (success auditing off): success is not reported.
	if _, why := newSecLogonMapper(false).MapWhy(on, now); why != dropSuccessOff {
		t.Fatalf("failures-only: %q", why)
	}
}

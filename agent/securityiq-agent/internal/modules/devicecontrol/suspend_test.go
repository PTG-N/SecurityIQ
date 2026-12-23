package devicecontrol

import (
	"context"
	"testing"

	"github.com/securityiq/agent/internal/command"
	"github.com/securityiq/agent/internal/events"
)

// Lane agentctl: suspending lifts blocks and the OS-wide policy and reports
// would-be blocks as detected; resuming enforces the applied section again.
func TestSuspendEnforcement(t *testing.T) {
	be := newFake(stick, keyboard)
	m, rt, _ := setup(t, be, "")
	sec := []byte(blockStorage)
	if err := m.ApplyPolicy(sec); err != nil {
		t.Fatal(err)
	}
	if res := m.Execute(context.Background(), applyCmd("c-apply", sec)); res.Status != command.Succeeded {
		t.Fatal(res)
	}
	if be.state("stick") != ActBlock {
		t.Fatal("not blocked")
	}
	if err := m.SuspendEnforcement(true, "safe_mode"); err != nil {
		t.Fatal(err)
	}
	if be.state("stick") != "" || be.global != nil && len(be.global.ClassActions) > 0 {
		t.Fatalf("still enforced while suspended: %q %+v", be.state("stick"), be.global)
	}
	extra := Device{Key: "stick3", VendorID: "abcd", ProductID: "0001", Class: ClassMassStorage, Bus: "usb"}
	be.setDevices(stick, keyboard, extra)
	m.runOnce()
	if be.state("stick3") != "" {
		t.Fatal("a new device was blocked while suspended")
	}
	detected := false
	for _, e := range eventsOf(rt, events.DeviceBlocked) {
		if e.ResponseStatus == events.RespDetected && e.Device != nil && e.Device.VendorID == "abcd" {
			detected = true
		}
	}
	if !detected {
		t.Fatal("would-be block not reported as detected")
	}
	if err := m.SuspendEnforcement(false, "resumed"); err != nil {
		t.Fatal(err)
	}
	if be.state("stick") != ActBlock || be.state("stick3") != ActBlock {
		t.Fatalf("not enforced again: %q %q", be.state("stick"), be.state("stick3"))
	}
	noInvalid(t, rt)
}

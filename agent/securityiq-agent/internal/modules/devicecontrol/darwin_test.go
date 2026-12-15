//go:build darwin

package devicecontrol

import (
	"context"
	"testing"
)

func TestDarwinRunRefusesOtherInvocations(t *testing.T) {
	for _, c := range [][]string{
		{"/bin/sh", "-c", "id"},
		{"/usr/sbin/diskutil", "eraseDisk", "disk4"},
		{"/usr/sbin/diskutil", "eject", "disk4; rm -rf /"},
		{"/usr/sbin/diskutil", "eject", "/dev/disk4"},
		{"/usr/sbin/ioreg", "-l"},
	} {
		if _, err := run(context.Background(), c[0], c[1:]...); err == nil {
			t.Errorf("%v was allowed", c)
		}
	}
}

// Inventory works on a real macOS host (read-only).
func TestDarwinListDevices(t *testing.T) {
	k := &iokit{}
	devs, err := k.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devs {
		if err := (eventsCheck{}).valid(d); err != nil {
			t.Errorf("%s: %v", d.Key, err)
		}
	}
	t.Logf("%d devices; console user %q", len(devs), k.ConsoleUser())
}

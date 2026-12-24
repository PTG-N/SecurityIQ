package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestUsageAndHealthListenerMustBeLoopback(t *testing.T) {
	var out bytes.Buffer
	if code := run(context.Background(), nil, &out); code != 2 || !strings.Contains(out.String(), "accessbroker serve") {
		t.Fatalf("no args: %d %q", code, out.String())
	}
	out.Reset()
	if code := run(context.Background(), []string{"serve", "-state", t.TempDir(), "-server", "https://cp", "-health-listen", "0.0.0.0:8449"}, &out); code != 1 ||
		!strings.Contains(out.String(), "loopback") {
		t.Fatalf("public health listener: %d %q", code, out.String())
	}
	for _, ok := range []string{"127.0.0.1:1", "[::1]:1"} {
		if err := checkLoopback(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	out.Reset()
	if code := run(context.Background(), []string{"serve", "-state", t.TempDir(), "-server", "https://cp", "-ca", "", "-broker-id", "brk-1", "-names", "b.test"}, &out); code != 1 ||
		!strings.Contains(out.String(), "SECURITYIQ_BROKER_CODE") {
		t.Fatalf("no registration code: %d %q", code, out.String())
	}
}

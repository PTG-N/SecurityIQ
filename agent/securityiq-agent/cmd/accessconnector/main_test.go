package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestUsageAndRegistrationNeedsCode(t *testing.T) {
	var out bytes.Buffer
	if code := run(context.Background(), []string{"bogus"}, &out); code != 2 || !strings.Contains(out.String(), "accessconnector serve") {
		t.Fatalf("bad command: %d %q", code, out.String())
	}
	out.Reset()
	if code := run(context.Background(), []string{"serve", "-state", t.TempDir(), "-server", "https://cp"}, &out); code != 1 ||
		!strings.Contains(out.String(), "-connector-id is required") {
		t.Fatalf("no id: %d %q", code, out.String())
	}
	out.Reset()
	if code := run(context.Background(), []string{"serve", "-state", t.TempDir(), "-server", "https://cp", "-connector-id", "conn-1"}, &out); code != 1 ||
		!strings.Contains(out.String(), "SECURITYIQ_CONNECTOR_CODE") {
		t.Fatalf("no code: %d %q", code, out.String())
	}
}

package esf

import (
	"strings"
	"testing"
)

func TestSummarize(t *testing.T) {
	none := func(string) bool { return false }
	mode, degraded, detail := Summarize([]Part{{Name: "process", Mode: "sysctl-poll"}, {Name: "network", Mode: "pcblist"}}, none)
	if mode != "pcblist+sysctl-poll" || degraded || detail != "" {
		t.Errorf("healthy: %q %v %q", mode, degraded, detail)
	}
	wants := func(t string) bool { return t == "dns_query" }
	_, degraded, detail = Summarize([]Part{{Name: "logon", Mode: "utmpx", Problem: "utmpx: permission denied"}}, wants)
	if !degraded || !strings.Contains(detail, "logon: utmpx: permission denied") || !strings.Contains(detail, "dns_query (") || strings.Contains(detail, "image_load") {
		t.Errorf("degraded detail %q", detail)
	}
	if mode, _, _ := Summarize(nil, none); mode != "idle" {
		t.Errorf("idle mode %q", mode)
	}
}

package telemetry

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestBaseName(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Windows\System32\notepad.exe`: "notepad.exe",
		`/usr/bin/bash`:                   "bash",
		`plain.exe`:                       "plain.exe",
		``:                                "",
	} {
		if got := baseName(in); got != want {
			t.Errorf("baseName(%q) = %q", in, got)
		}
	}
}

func TestTruncate(t *testing.T) {
	if truncate("short", 10) != "short" {
		t.Fatal("short string changed")
	}
	s := strings.Repeat("é", 10) // 2 bytes each
	got := truncate(s, 5)
	if !strings.HasSuffix(got, "[truncated]") || !utf8.ValidString(got) {
		t.Fatalf("got %q", got)
	}
}

func TestRegistryHive(t *testing.T) {
	for in, want := range map[string]string{
		`\REGISTRY\MACHINE\SOFTWARE\Run`:  `HKLM\SOFTWARE\Run`,
		`\Registry\User\S-1-5-21\Console`: `HKU\S-1-5-21\Console`,
		`\REGISTRY\A\{guid}\x`:            `HKA\{guid}\x`,
		`\REGISTRY\ANOTHER`:               `\REGISTRY\ANOTHER`,
		`Software\Relative`:               `Software\Relative`,
	} {
		if got := registryHive(in); got != want {
			t.Errorf("registryHive(%q) = %q want %q", in, got, want)
		}
	}
}

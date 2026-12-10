package pathsafe

import (
	"errors"
	"runtime"
	"testing"
)

func TestLocalAbs(t *testing.T) {
	good := []string{`C:\Users\a\x.exe`, `c:/data/x`, `D:\`, "/usr/bin/x", "/", "/home/a/.ssh/x..y"}
	bad := map[string]error{
		`\\attacker\share`:            ErrNetwork,
		`\\attacker\share\x.exe`:      ErrNetwork,
		`//attacker/share`:            ErrNetwork,
		`\\?\UNC\attacker\share`:      ErrNetwork,
		`\\?\C:\Windows\x`:            ErrNetwork,
		`\\.\pipe\x`:                  ErrNetwork,
		`\\.\PhysicalDrive0`:          ErrNetwork,
		`\??\C:\x`:                    ErrNetwork,
		`/??/C:/x`:                    ErrNetwork,
		`\/attacker\share`:            ErrNetwork,
		`C:x`:                         ErrRelative,
		`\Windows\x`:                  ErrRelative,
		"relative/x":                  ErrRelative,
		"":                            ErrRelative,
		`C:\x\..`:                     ErrDotDot,
		`C:\a\..\windows\x`:           ErrDotDot,
		"/tmp/../etc/shadow":          ErrDotDot,
		"/tmp/..":                     ErrDotDot,
		"/tmp/x\x00y":                 ErrChars,
		"/tmp/x\ny":                   ErrChars,
		`C:\x:stream`:                 ErrChars,
		`C:\Users\a\evil.exe:Zone.Id`: ErrChars,
	}
	for _, p := range good {
		if err := LocalAbs(p); err != nil {
			t.Errorf("LocalAbs(%q) = %v, want nil", p, err)
		}
	}
	for p, want := range bad {
		if err := LocalAbs(p); !errors.Is(err, want) {
			t.Errorf("LocalAbs(%q) = %v, want %v", p, err, want)
		}
	}
}

func TestForOS(t *testing.T) {
	cases := []struct {
		p, goos string
		ok      bool
	}{
		{`C:\x`, "windows", true},
		{"/usr/bin/x", "windows", false},
		{"/usr/bin/x", "linux", true},
		{"/usr/bin/x", "darwin", true},
		{`C:\x`, "linux", false},
		{`/tmp/a\b`, "linux", false},
		{`\\srv\share`, "windows", false},
	}
	for _, c := range cases {
		if err := ForOS(c.p, c.goos); (err == nil) != c.ok {
			t.Errorf("ForOS(%q, %s) = %v, want ok=%v", c.p, c.goos, err, c.ok)
		}
	}
	if runtime.GOOS != "windows" {
		if err := Local("/tmp"); err != nil {
			t.Errorf("Local(/tmp) = %v", err)
		}
	}
}

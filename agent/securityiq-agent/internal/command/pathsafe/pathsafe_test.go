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

// slashVariants spells p with every combination of '/' and '\' in place
// of its slashes.
func slashVariants(p string) []string {
	out := []string{""}
	for _, r := range p {
		var next []string
		for _, s := range out {
			if r == '\\' || r == '/' {
				next = append(next, s+`\`, s+"/")
			} else {
				next = append(next, s+string(r))
			}
		}
		out = next
	}
	return out
}

// Every slash spelling of the UNC, device and NT namespace prefixes is
// refused by LocalAbs and by ForOS for every OS (proposal
// prevent-pushed-sets-docs.md, pathsafe gaps).
func TestNTPrefixesEverySlashVariant(t *testing.T) {
	prefixes := []string{
		`\\host\share\x`, `\\?\C:\x`, `\\?\UNC\host\share\x`, `\\.\pipe\x`, `\\.\C:\x`,
		`\??\C:\x`, `\??\UNC\host\share\x`, `\GLOBAL??\C:\x`, `\global??\UNC\host\x`, `\??`,
	}
	n := 0
	for _, base := range prefixes {
		for _, p := range slashVariants(base) {
			n++
			if err := LocalAbs(p); !errors.Is(err, ErrNetwork) {
				t.Errorf("LocalAbs(%q) = %v, want ErrNetwork", p, err)
			}
			for _, goos := range []string{"windows", "linux", "darwin"} {
				if err := ForOS(p, goos); err == nil {
					t.Errorf("ForOS(%q, %s) accepted", p, goos)
				}
			}
		}
	}
	if n < 150 {
		t.Fatalf("only %d variants generated", n)
	}
	// The proposal's case: a POSIX-looking path that is an NT namespace path.
	if err := LocalAbs(`/??\UNC\host\x`); !errors.Is(err, ErrNetwork) {
		t.Fatalf("/??\\UNC\\host\\x: %v", err)
	}
	// Names that only look similar stay valid.
	for _, p := range []string{"/tmp/??", `C:\a\??x`, "/GLOBAL", "/x/GLOBAL??/y", "/???"} {
		if err := LocalAbs(p); err != nil {
			t.Errorf("LocalAbs(%q) = %v, want nil", p, err)
		}
	}
}

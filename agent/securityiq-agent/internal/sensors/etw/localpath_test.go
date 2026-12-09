package etw

import "testing"

func TestCheckLocalAbs(t *testing.T) {
	good := []string{`C:\Users\bob\Downloads\x.exe`, `c:/temp/a`, `D:\`, `/etc/ssh`, `/home/bob/x`, `C:\a\.\b`}
	for _, p := range good {
		if err := CheckLocalAbs(p); err != nil {
			t.Errorf("%q refused: %v", p, err)
		}
	}
	bad := []string{
		``, `\\attacker\share\x`, `//attacker/share/x`, `\\?\UNC\attacker\share`, `\\?\C:\Windows\x`, `\\.\pipe\x`,
		`\??\C:\x`, `\/attacker/x`, `/\attacker\x`, `\Windows\x`, `C:x`, `C:`, `x\y`, `relative`,
		`C:\x\..`, `C:\x\..\Windows`, `/etc/../root`, "C:\\x\x00", `C:\x\file.txt:stream`, `C:\x\NUL`,
		`C:\x\con.txt`, `C:\x\COM1`, `C:\x\evil.exe.`, `C:\x\evil.exe `, `C:\x\lpt9.log`,
	}
	for _, p := range bad {
		if err := CheckLocalAbs(p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
	// POSIX paths keep backslashes and colons as ordinary characters.
	if err := CheckLocalAbs(`/srv/a:b\c`); err != nil {
		t.Errorf("posix name with ':' and '\\' refused: %v", err)
	}
}

func TestPathWithin(t *testing.T) {
	cases := []struct {
		root, p string
		fold    bool
		want    bool
	}{
		{`C:\Windows`, `c:\windows\system32\x.dll`, true, true},
		{`C:\Windows`, `C:\Windows`, true, true},
		{`C:\Windows`, `C:\WindowsApps\x`, true, false},
		{`C:\Windows`, `C:/Windows/./System32`, true, true},
		{`C:\Windows`, `D:\Windows\x`, true, false},
		{`/var/lib/siq`, `/var/lib/siq2/x`, false, false},
		{`/var/lib/siq`, `/var/lib/siq/q/x`, false, true},
		{`/var/lib/siq`, `/VAR/lib/siq/x`, false, false},
	}
	for _, c := range cases {
		if got := PathWithin(c.root, c.p, c.fold); got != c.want {
			t.Errorf("PathWithin(%q, %q) = %v", c.root, c.p, got)
		}
	}
}

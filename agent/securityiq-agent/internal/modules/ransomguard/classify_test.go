package ransomguard

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"strings"
	"testing"
)

func encrypted(n int) []byte {
	key := make([]byte, 32)
	iv := make([]byte, 16)
	_, _ = rand.Read(key)
	blk, _ := aes.NewCipher(key)
	out := make([]byte, n)
	cipher.NewCTR(blk, iv).XORKeyStream(out, []byte(strings.Repeat("quarterly report, confidential. ", n/32+1))[:n])
	return out
}

func randomBytes(n int) []byte { b := make([]byte, n); _, _ = rand.Read(b); return b }

func TestJudge(t *testing.T) {
	text := []byte(strings.Repeat("Name,Amount,Date\nAlice,100,2026-12-01\n", 200))
	zip := append([]byte{'P', 'K', 3, 4}, randomBytes(4000)...)
	jpeg := append([]byte{0xFF, 0xD8, 0xFF, 0xE0}, randomBytes(4000)...)
	gz := append([]byte{0x1F, 0x8B, 8, 0}, randomBytes(4000)...)
	for _, c := range []struct {
		name string
		data []byte
		want verdict
	}{
		{"a.csv", text, vNormal}, {"a.csv", encrypted(4096), vEncrypted}, {"a.docx", zip, vNormal},
		{"a.docx", encrypted(4096), vEncrypted}, {"a.jpg", jpeg, vNormal}, {"a.txt.gz", gz, vNormal},
		{"a.bin", randomBytes(4096), vEncrypted}, {"tiny.txt", encrypted(100), vUnknown},
	} {
		if v, e := judge(c.name, c.data, 7.2); v != c.want {
			t.Errorf("%s: verdict %d (entropy %.2f), want %d", c.name, v, e, c.want)
		}
	}
}

func TestSuspiciousRename(t *testing.T) {
	for _, c := range []struct {
		old, new string
		want     bool
	}{
		{`C:\d\a.docx`, `C:\d\a.docx.locked`, true}, {"/d/a.txt", "/d/a.txt.siqsim", true}, {"/d/a.txt", "/d/a.encrypted", true},
		{`C:\d\a.docx.tmp`, `C:\d\a.docx`, false}, {"/d/a.jpg.part", "/d/a.jpg", false}, {"/d/a.txt", "/d/a.txt.bak", false},
		{"/d/a.txt", "/d/b.txt", false}, {"/d/~a.tmp", "/d/a.zzz", false}, {"/d/a.txt", "/d/a.gz", false},
	} {
		if got := suspiciousRename(c.old, c.new); got != c.want {
			t.Errorf("%s -> %s: %v", c.old, c.new, got)
		}
	}
}

func TestMatchShadow(t *testing.T) {
	yes := map[string][3]string{
		"vssadmin_delete_shadows":            {"vssadmin.exe", `C:\Windows\System32\vssadmin.exe`, `vssadmin.exe Delete Shadows /All /Quiet`},
		"vssadmin_resize_shadowstorage":      {"vssadmin.exe", "", `vssadmin resize shadowstorage /for=c: /on=c: /maxsize=401MB`},
		"wmic_shadowcopy_delete":             {"WMIC.exe", "", `wmic shadowcopy delete /nointeractive`},
		"powershell_win32_shadowcopy_delete": {"powershell.exe", "", `powershell -c "Get-WmiObject Win32_Shadowcopy | ForEach-Object { $_.Delete() }"`},
		"powershell_win32_shadowcopy_remove": {"pwsh.exe", "", `pwsh -c Get-CimInstance Win32_ShadowCopy | Remove-CimInstance`},
		"diskshadow_delete_shadows":          {"diskshadow.exe", "", `diskshadow /s x.txt delete shadows all`},
		"wbadmin_delete_catalog":             {"wbadmin.exe", "", `wbadmin delete catalog -quiet`},
		"wbadmin_delete_systemstatebackup":   {"wbadmin.exe", "", `wbadmin DELETE SYSTEMSTATEBACKUP -keepVersions:0`},
		"bcdedit_recovery_disabled":          {"bcdedit.exe", "", `bcdedit /set {default} recoveryenabled No`},
		"bcdedit_ignore_all_failures":        {"bcdedit.exe", "", `bcdedit /set {default} bootstatuspolicy ignoreallfailures`},
	}
	for want, c := range yes {
		if got := matchShadow(c[0], c[1], c[2]); got != want {
			t.Errorf("%s: matched %q", c[2], got)
		}
	}
	for _, c := range [][3]string{
		{"vssadmin.exe", "", "vssadmin list shadows"}, {"wbadmin.exe", "", "wbadmin get versions"},
		{"notepad.exe", "", "notepad vssadmin delete shadows"}, {"bcdedit.exe", "", "bcdedit /enum"},
		{"wmic.exe", "", "wmic shadowcopy list"}, {"powershell.exe", "", "Get-WmiObject Win32_ShadowCopy"},
	} {
		if got := matchShadow(c[0], c[1], c[2]); got != "" {
			t.Errorf("%s: false match %s", c[2], got)
		}
	}
}

func TestParsePolicy(t *testing.T) {
	s, err := parsePolicy(nil)
	if err != nil || s.enabled || s.mode != ModeDetect || s.minFiles != 10 {
		t.Fatalf("defaults %+v %v", s, err)
	}
	for _, bad := range []string{`{"mode":"kill"}`, `{"window":"1s"}`, `{"min_files":1}`, `{"entropy_threshold":9}`,
		`{"isolate":"yes"}`, `{"allow_processes":["\\\\server\\share\\x.exe"]}`, `{"allow_processes":["rel/x"]}`, `{"x":1}`} {
		if _, err := parsePolicy([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	s, err = parsePolicy([]byte(`{"enabled":true,"mode":"protect","window":"5s","min_files":5,"isolate":"auto","max_samples_per_tree":0,"linux_watch_roots":["/srv"]}`))
	if err != nil || s.mode != ModeProtect || s.minFiles != 5 || s.maxSamples != 0 || s.watchRoots[0] != "/srv" {
		t.Fatalf("%+v %v", s, err)
	}
}

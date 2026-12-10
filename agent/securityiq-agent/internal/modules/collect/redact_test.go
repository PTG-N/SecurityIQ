package collect

import (
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/events"
)

// SR-10 (security review 2026-12-10): credential forms the shared
// name-based redactor let through must not leave the collector.
func TestRedactValueSR10Forms(t *testing.T) {
	cases := []struct{ in, secret string }{
		{`mysql -uroot -pS3cretPass db`, "S3cretPass"},
		{`/usr/bin/mysqldump -p'Quoted Pass' db`, "Quoted Pass"},
		{`curl -u alice:Hunter2Pass https://x`, "Hunter2Pass"},
		{`curl --user=alice:Hunter2Pass https://x`, "Hunter2Pass"},
		{`curl -H "Authorization: Bearer abcDEF123456789xyz" https://x`, "abcDEF123456789xyz"},
		{`wget --header "Authorization: Basic YWxpY2U6cGFzcw==" https://x`, "YWxpY2U6cGFzcw=="},
		{`net use \\srv\c$ NetPass1 /user:corp\bob`, "NetPass1"},
		{`net.exe use Z: \\srv\share NetPass2 /user:bob`, "NetPass2"},
		{`net use \\srv\share /user:bob NetPass3`, "NetPass3"},
		{`net user bob NewPass4 /add`, "NewPass4"},
		{`psql postgresql://app:DbPass5@db:5432/app`, "DbPass5"},
		{`sshpass -p SshPass6 ssh host`, "SshPass6"},
		{`sshpass -pSshPass7 ssh host`, "SshPass7"},
		{`cmdkey /add:srv /user:bob /pass:CmdPass8`, "CmdPass8"},
		{`schtasks /create /tn x /ru bob /rp TaskPass9 /tr c:\x.exe`, "TaskPass9"},
		{`schtasks /create /s srv /u bob /p TaskPass10 /tn x`, "TaskPass10"},
		{`az login -u bob@corp.com -p AzPass11`, "AzPass11"},
		{`tool /p:SlashPass12`, "SlashPass12"},
		{`agent --enrol eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJlX2hlcmU`, "eyJzdWIiOiIxMjM0NTYifQ"},
		{`sync.exe ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78`, "ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78"},
		{`/usr/bin/tool --password hunter2 TOKEN=abc123`, "hunter2"},
	}
	for _, c := range cases {
		got := redactValue(c.in)
		if strings.Contains(got, c.secret) || !strings.Contains(got, redacted) {
			t.Errorf("%q -> %q: secret %q kept", c.in, got, c.secret)
		}
	}
}

// Redaction must not destroy what analysts triage on.
func TestRedactValueKeepsUsefulText(t *testing.T) {
	keep := []string{
		`/usr/sbin/sshd -D -p 22`,
		`mysql -p mydb`, // prompts for the password; "mydb" is a database
		`C:\Windows\System32\svchost.exe -k netsvcs -p -s Schedule`,
		`xcopy /P C:\src D:\dst`,
		`sha256sum e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`,
		`"C:\Program Files\App\{3F2504E0-4F89-11D3-9A0C-0305E82C3301}\app.exe"`,
		`net use \\srv\share /user:bob`,
		`net user bob /domain`,
		`powershell.exe -NoProfile -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA`,
		`/opt/app/lib/VeryLongLibraryNameWithMixedCase1234567890/bin/run`,
	}
	for _, s := range keep {
		if got := redactValue(s); got != s {
			t.Errorf("%q changed to %q", s, got)
		}
	}
}

// Service image paths and event parameters carry arguments, so they are
// redacted too; hashes and names are not.
func TestSanitiseRedactsPathsAndParams(t *testing.T) {
	r := sanitise(Row{
		"path":    `C:\svc\agent.exe /pass:SvcPass1`,
		"param2":  `net user bob EvtPass2 /add`,
		"url":     `https://u:UrlPass3@host/x`,
		"sha256":  "ABCDEFabcdef0123456789ABCDEFabcdef0123456789",
		"name":    "svc",
		"cmdline": "curl -u a:CmdPass4 x",
	})
	for k, secret := range map[string]string{"path": "SvcPass1", "param2": "EvtPass2", "url": "UrlPass3", "cmdline": "CmdPass4"} {
		if strings.Contains(r[k].(string), secret) {
			t.Errorf("%s not redacted: %v", k, r[k])
		}
	}
	if r["sha256"] != "ABCDEFabcdef0123456789ABCDEFabcdef0123456789" || r["name"] != "svc" {
		t.Errorf("non-secret fields changed: %v", r)
	}
}

// The prefilter in redactValue must never skip a value the shared redactor
// would change.
func TestSharedKeywordsCoverSharedRedactor(t *testing.T) {
	for _, s := range []string{
		"x TOKEN=a", "--password a", "-Secret a", "PASSWD=a", "MYSQL_PWD=a", "--apikey a", "API_KEY=a",
		"api-key: a", "--credential a", "PRIVATE_KEY=a", "private-key=a", "--auth-token a", "AWS_SECRET_ACCESS_KEY=a",
	} {
		if events.RedactCommandLine(s) == s {
			t.Fatalf("shared redactor no longer redacts %q; update this list", s)
		}
		if !containsAny(strings.ToLower(s), sharedKeywords) {
			t.Errorf("%q is redacted by the shared redactor but skipped by the prefilter", s)
		}
	}
}

// Redaction runs on every string a bundle holds, so values with nothing to
// redact must be cheap: no quadratic scans over long words.
func BenchmarkRedactValueLongPath(b *testing.B) {
	s := strings.Repeat("B", 2000)
	for i := 0; i < b.N; i++ {
		redactValue(s)
	}
}

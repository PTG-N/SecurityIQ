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
		`C:\Windows\System32\svchost.exe -k netsvcs -p -s Schedule`,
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

// Two values collect used to keep are now redacted, because collect runs
// the shared redactor on every value and the shared rules are broader:
// "-p <word>" after mysql and "/p <word>" after any tool. This matches what
// telemetry events carry for the same command lines; over-redaction is the
// fail-closed side. Narrowing those rules is for the shared redactor.
func TestRedactValueSharedBroaderForms(t *testing.T) {
	for in, want := range map[string]string{
		`mysql -p mydb`:          `mysql -p [REDACTED]`,
		`xcopy /P C:\src D:\dst`: `xcopy /P [REDACTED] D:\dst`,
	} {
		if got := redactValue(in); got != want || got != events.RedactCommandLine(in) {
			t.Errorf("%q -> %q, want %q (shared %q)", in, got, want, events.RedactCommandLine(in))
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

// redactValue must redact everything the shared redactor does (it used to
// skip the shared redactor unless a name-based keyword was present).
func TestRedactValueCoversSharedRedactor(t *testing.T) {
	for _, s := range []string{
		"x TOKEN=a", "--password a", "-Secret a", "PASSWD=a", "MYSQL_PWD=a", "--apikey a", "API_KEY=a",
		"api-key: a", "--credential a", "PRIVATE_KEY=a", "private-key=a", "--auth-token a", "AWS_SECRET_ACCESS_KEY=a",
	} {
		shared := events.RedactCommandLine(s)
		if shared == s {
			t.Fatalf("shared redactor no longer redacts %q; update this list", s)
		}
		if got := redactValue(s); got != shared {
			t.Errorf("%q: collect %q, shared %q", s, got, shared)
		}
	}
}

// SR-10 re-test (docs/agent/reviews/2026-12-11-security-review-2.md): the
// eleven password forms that passed both the shared redactor and collect's
// must not leave the collector, as command lines or as other row fields.
func TestRedactValueReview2Forms(t *testing.T) {
	const secret = "S3cretPass"
	cases := []struct{ name, in string }{
		{"sqlcmd -P", `sqlcmd -S db -U sa -P S3cretPass`},
		{"psexec -p", `psexec \\host -u admin -p S3cretPass cmd`},
		{"docker login -p", `docker login -u bob -p S3cretPass registry`},
		{"net use /user:x PASS", `net use \\srv\c$ /user:corp\admin S3cretPass`},
		{"smbclient -U user%PASS", `smbclient //srv/c$ -U admin%S3cretPass`},
		{"impacket dom/user:PASS@host", `secretsdump.py corp/admin:S3cretPass@10.0.0.1`},
		{"ldapsearch -w", `ldapsearch -x -D cn=admin -w S3cretPass`},
		{"openssl -passin pass:", `openssl pkcs12 -in a.pfx -passin pass:S3cretPass`},
		{"7z -pPASS", `7z a -pS3cretPass out.7z x`},
		{"rdesktop -p", `rdesktop -u admin -p S3cretPass host`},
		{"ConvertTo-SecureString", `ConvertTo-SecureString "S3cretPass" -AsPlainText -Force`},
		// Variants as collect sees them: full paths, quoting, case.
		{"sqlcmd attached", `"C:\Program Files\Microsoft SQL Server\sqlcmd.exe" -S db -U sa -PS3cretPass -Q "select 1"`},
		{"psexec64 path", `"C:\Tools\PsExec64.exe" \\host -u admin -p S3cretPass cmd`},
		{"podman login", `podman login --username bob -p S3cretPass quay.io`},
		{"NET USE upper", `NET USE Z: \\srv\share /USER:corp\admin S3cretPass /persistent:no`},
		{"rpcclient quoted", `rpcclient -U "admin%S3cretPass" 10.0.0.1`},
		{"impacket-wmiexec", `impacket-wmiexec admin:S3cretPass@10.0.0.1`},
		{"ldapmodify attached", `ldapmodify -H ldap://dc -D cn=admin -wS3cretPass -f x.ldif`},
		{"openssl -passout", `openssl rsa -in k.pem -passout pass:S3cretPass -out k2.pem`},
		{"7z.exe path", `"C:\Program Files\7-Zip\7z.exe" x -pS3cretPass a.7z`},
		{"ConvertTo-SecureString -String", `powershell -c "$p = ConvertTo-SecureString -String 'S3cretPass' -AsPlainText -Force"`},
	}
	for _, c := range cases {
		got := redactValue(c.in)
		if strings.Contains(got, secret) || !strings.Contains(got, redacted) {
			t.Errorf("%s: %q -> %q", c.name, c.in, got)
		}
		// Collect keeps at least what the shared redactor removes.
		if shared := events.RedactCommandLine(c.in); strings.Contains(shared, secret) {
			t.Errorf("%s: shared redactor keeps the secret: %q", c.name, shared)
		}
		r := sanitise(Row{"cmdline": c.in, "param3": c.in})
		for k, v := range r {
			if strings.Contains(v.(string), secret) {
				t.Errorf("%s: row field %s not redacted: %q", c.name, k, v)
			}
		}
	}
}

// The review-2 rules leave look-alikes alone in collected values too.
func TestRedactValueReview2NoFalsePositives(t *testing.T) {
	for _, s := range []string{
		`docker run -p 8080:80 nginx`,
		`docker pull org/img:1.0@sha256:abcdef`,
		`sqlcmd -S db -E -p`,
		`ldapsearch -x -W -D cn=admin -b dc=x`,
		`7z a -p out.7z x`,
		`openssl enc -pass env:PW -in a`,
		`net use \\srv\c$ /user:corp\admin /persistent:no`,
		`ssh -p 2222 user@host`,
	} {
		if got := redactValue(s); got != s {
			t.Errorf("%q changed to %q", s, got)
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

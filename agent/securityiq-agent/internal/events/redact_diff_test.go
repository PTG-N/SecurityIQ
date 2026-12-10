package events

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

// referenceRedact is RedactCommandLine as it was before the keyword
// prefilters (core round 6), kept to prove the output is unchanged.
func referenceRedact(s string) string {
	if s == "" {
		return s
	}
	s = secretArg.ReplaceAllString(s, "${1}[REDACTED]")
	for _, re := range extraSecrets {
		s = re.ReplaceAllString(s, "${1}[REDACTED]${3}")
	}
	if passwordDashP.MatchString(s) {
		s = shortPasswordFlag.ReplaceAllStringFunc(s, func(m string) string {
			sm := shortPasswordFlag.FindStringSubmatch(m)
			if sm[3] == "[REDACTED]" {
				return m
			}
			return sm[1] + sm[2] + "[REDACTED]"
		})
	}
	return s
}

var referenceCommandKey = regexp.MustCompile(`(?i)cmd|command`)

// redactCorpus is hand-written lines plus random lines built from the
// fragments every rule looks for, in every case, with Unicode look-alikes
// (Kelvin sign, long s) that only case folding matches.
func redactCorpus(n int) []string {
	corpus := []string{
		`sudo env SECURITYIQ_ENROLMENT_SECRET=abc123 dpkg -i x.deb`,
		`install.ps1 -EnrolmentToken 9f8e7d -Server https://siq`,
		`mysql -u root -pS3cretPass db`, `MYSQL -u root -p S3cret`, `sshpass -p S3cretPass ssh host`,
		`curl -u admin:S3cretPass https://x`, `curl -H "Authorization: Bearer eyJhbGciOi.S3cret" https://x`,
		`net use \\srv\c$ S3cretPass /user:corp\admin`, `NET.EXE USE \\srv\c$ pw /user:x`,
		`psql postgresql://app:S3cretPass@db/app`, `cmdkey /add:srv /user:admin /pass:S3cretPass`,
		`schtasks /create /ru admin /rp S3cretPass /tn x /tr y`, `az login --service-principal -u id -p S3cretPass`,
		`tool --key ghp_abcdefghijklmnopqrstuvwxyz0123456789`, `aws configure set aws_access_key_id AKIAABCDEFGHIJKLMNOP`,
		`java -Dspring.datasource.password=hunter2 -jar app.jar`, `x PRIVATE_KEY=abc`, `x private-key: abc`,
		`ſecret=abc`, `api_\u212Aey=abc`, `TOKEN=ſ`, `--paſſword x`, `Bearer\u212A x`,
		`ssh -p 2222 host`, `psql -p 5432 -U app db`, `git clone https://github.com/org/repo`,
		`robocopy C:\a D:\b /mir`, `powershell -enc SQBFAFgA`, ``, ` `, `-p`, `/p`, `://`, `a://b:c@d`,
		strings.Repeat("B", 32000), strings.Repeat("token=x ", 500),
	}
	frags := []string{
		"token", "TOKEN", "Secret", "password", "PASSWD", "pwd", "apikey", "API_KEY", "api-key", "Credential",
		"private_key", "privatekey", "=", ":", " ", "  ", "\t", "--", "-", "-p", "-P", "-u", "--user", "--proxy-user",
		"/p:", "/pass:", "/rp ", "/sp ", "/P ", "net ", "net.exe ", "use ", "\\\\srv\\c$ ", "/user:x ", "mysql ",
		"mariadb ", "sshpass ", "az ", "az.cmd ", "login ", "https://", "u:", "@h", "Authorization: ", "Basic ",
		"bearer ", "eyJabcdefghij.abcdefghij.abcdefghij", "ghp_", "gho_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"github_pat_", "xoxb-", "AKIA", "ABCDEFGHIJKLMNOP", "\"q u\"", "'s q'", "\"", "'", "x", "S3cret", "42",
		"C:\\Program Files\\", "/usr/bin/", "ſ", "\u212A", "é", "[REDACTED]", "cmd", "Command",
		// Security review 2 forms.
		"sqlcmd ", "OSQL.exe ", "bcp ", "-P ", "-PS3cret", "docker ", "podman ", "login ", "/USER:d\\u ",
		"-U ", "u%S3cret", "secretsdump.py ", "impacket-wmiexec ", "corp/admin:", "@10.0.0.1", "ldapsearch ",
		"-w ", "-W ", "-passin ", "-passout ", "pass:", "env:", "7z ", "7z.exe ", "unrar ", "-pS3cret",
		"psexec ", "PsExec64.exe ", "rdesktop ", "ConvertTo-SecureString ", "-String ", "-AsPlainText ", "-Force ",
	}
	r := rand.New(rand.NewSource(1))
	for i := 0; i < n; i++ {
		var b strings.Builder
		for j, k := 0, 1+r.Intn(14); j < k; j++ {
			b.WriteString(frags[r.Intn(len(frags))])
		}
		corpus = append(corpus, b.String())
	}
	return corpus
}

// TestRedactMatchesReference: the prefiltered redactor gives exactly the
// reference output on every corpus line.
func TestRedactMatchesReference(t *testing.T) {
	n := 8000
	if testing.Short() {
		n = 1000
	}
	for _, in := range redactCorpus(n) {
		if got, want := RedactCommandLine(in), referenceRedact(in); got != want {
			t.Fatalf("output differs for %q\n got %q\nwant %q", in, got, want)
		}
		if isCommandKey(in) != referenceCommandKey.MatchString(in) {
			t.Fatalf("isCommandKey differs for %q", in)
		}
	}
}

func benchInputs() map[string]string {
	java := "java -Xms512m -Xmx2g -XX:+UseG1GC -Dfile.encoding=UTF-8 -Dlog4j.configurationFile=/opt/app/conf/log4j2.xml " +
		"-cp /opt/app/lib/a.jar:/opt/app/lib/b.jar:/opt/app/lib/c.jar com.example.Main --server.port=8080 "
	for len(java) < 32<<10 {
		java += "-Dmodule.path=/opt/app/modules/m" + strings.Repeat("x", 20) + " "
	}
	return map[string]string{
		"2KB_plain":        strings.Repeat("B", 2000),
		"32KB_plain":       strings.Repeat("B", 32000),
		"32KB_java":        java[:32<<10],
		"short_secret":     `mysql -u root -pS3cretPass db`,
		"32KB_with_secret": java[:32<<10-30] + " --password=hunter2",
	}
}

func BenchmarkRedactCommandLine(b *testing.B) {
	for name, in := range benchInputs() {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(in)))
			for i := 0; i < b.N; i++ {
				RedactCommandLine(in)
			}
		})
	}
}

func BenchmarkRedactReference(b *testing.B) {
	for name, in := range benchInputs() {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(in)))
			for i := 0; i < b.N; i++ {
				referenceRedact(in)
			}
		})
	}
}

// TestRedactPlainValueIsFast is the proposal's budget, made robust to slow
// or -race test machines by comparing with the reference on the same
// machine: a 32 KB value with nothing to redact must be at least 20 times
// faster than the unfiltered redactor (measured: about 100 µs against
// 17 ms on a 2-vCPU sandbox without -race; see the benchmarks).
func TestRedactPlainValueIsFast(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	in := benchInputs()["32KB_java"]
	fast := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			RedactCommandLine(in)
		}
	})
	ref := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			referenceRedact(in)
		}
	})
	if fast.NsPerOp()*20 > ref.NsPerOp() {
		t.Fatalf("32 KB plain value: %d ns per call, reference %d ns", fast.NsPerOp(), ref.NsPerOp())
	}
}

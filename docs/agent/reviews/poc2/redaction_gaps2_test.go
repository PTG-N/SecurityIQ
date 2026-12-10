// PoC (security review 2, 11 Dec 2026, SR-10 re-test / SR2-07). NOT part of the build.
// Copy into internal/events/ of a TEMPORARY copy of the agent tree:
//
//	go test -run TestPoC2RedactionGaps -v ./internal/events/
//
// (The same strings also pass collect's redactValue; change the package and
// call to check it.)
package events

import (
	"strings"
	"testing"
)

func TestPoC2RedactionGaps(t *testing.T) {
	for _, s := range []string{
		`sqlcmd -S db -U sa -P S3cretPass`,
		`psexec \\host -u admin -p S3cretPass cmd`,
		`docker login -u bob -p S3cretPass registry`,
		`net use \\srv\c$ /user:corp\admin S3cretPass`,
		`smbclient //srv/c$ -U admin%S3cretPass`,
		`secretsdump.py corp/admin:S3cretPass@10.0.0.1`,
		`ldapsearch -x -D cn=admin -w S3cretPass`,
		`openssl pkcs12 -in a.pfx -passin pass:S3cretPass`,
		`7z a -pS3cretPass out.7z x`,
		`rdesktop -u admin -p S3cretPass host`,
		`ConvertTo-SecureString "S3cretPass" -AsPlainText -Force`,
	} {
		if out := RedactCommandLine(s); strings.Contains(out, "S3cretPass") {
			t.Logf("CONFIRMED gap: %q", out)
		}
	}
}

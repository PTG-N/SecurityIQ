package events

import (
	"strings"
	"testing"
)

// Security review 2, SR-10 re-test (PoC poc2/redaction_gaps2_test.go):
// eleven common password forms that passed the redactor.
func TestRedactReview2Forms(t *testing.T) {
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
		// Variants.
		`SQLCMD.EXE -S db -U sa -PS3cretPass -Q "select 1"`,
		`"C:\Tools\PsExec64.exe" \\host -u admin -p S3cretPass cmd`,
		`podman login --username bob -p S3cretPass quay.io`,
		`NET USE Z: \\srv\share /USER:corp\admin S3cretPass /persistent:no`,
		`rpcclient -U "admin%S3cretPass" 10.0.0.1`,
		`impacket-wmiexec admin:S3cretPass@10.0.0.1`,
		`python3 /opt/impacket/examples/psexec.py -debug corp/admin:S3cretPass@host`,
		`ldapmodify -H ldap://dc -D cn=admin -wS3cretPass -f x.ldif`,
		`openssl rsa -in k.pem -passout pass:S3cretPass -out k2.pem`,
		`"C:\Program Files\7-Zip\7z.exe" x -pS3cretPass a.7z`,
		`unrar x -pS3cretPass a.rar`,
		`powershell -c "$p = ConvertTo-SecureString -String 'S3cretPass' -AsPlainText -Force"`,
		`powershell ConvertTo-SecureString -AsPlainText -Force -String S3cretPass`,
	} {
		out := RedactCommandLine(s)
		if strings.Contains(out, "S3cretPass") {
			t.Errorf("not redacted: %q -> %q", s, out)
		}
		if out != referenceRedact(s) {
			t.Errorf("fast and reference differ for %q", s)
		}
	}
}

// The new rules leave look-alikes alone.
func TestRedactReview2NoFalsePositives(t *testing.T) {
	for _, s := range []string{
		`docker run -p 8080:80 nginx`,
		`docker pull org/img:1.0@sha256:abcdef`,
		`sqlcmd -S db -E -p`,
		`ldapsearch -x -W -D cn=admin -b dc=x`,
		`7z a -p out.7z x`,
		`openssl enc -pass env:PW -in a`,
		`openssl enc -pass file:pw.txt -in a`,
		`net use \\srv\c$ /user:corp\admin /persistent:no`,
		`net use \\srv\c$ /user:corp\admin *`,
		`git clone git@github.com:org/repo.git`,
		`ssh -p 2222 user@host`,
		`python3 app.py --listen 0.0.0.0:8080`,
	} {
		if out := RedactCommandLine(s); out != s {
			t.Errorf("changed: %q -> %q", s, out)
		}
	}
}

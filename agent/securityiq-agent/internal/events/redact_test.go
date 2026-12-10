package events

import "testing"

func TestRedactCommandLine(t *testing.T) {
	cases := map[string]string{
		`sudo env SECURITYIQ_ENROLMENT_SECRET=abc123 dpkg -i x.deb`: `sudo env SECURITYIQ_ENROLMENT_SECRET=[REDACTED] dpkg -i x.deb`,
		`install.ps1 -EnrolmentToken 9f8e7d -Server https://siq`:    `install.ps1 -EnrolmentToken [REDACTED] -Server https://siq`,
		`curl --password=hunter2 https://x`:                         `curl --password=[REDACTED] https://x`,
		`mysql --user root --password "p w"`:                        `mysql --user root --password [REDACTED]`,
		`app API_KEY='k e y' run`:                                   `app API_KEY=[REDACTED] run`,
		`notepad.exe C:\Users\a\tokens-report.txt`:                  `notepad.exe C:\Users\a\tokens-report.txt`,
		`powershell -enc SQBFAFgA`:                                  `powershell -enc SQBFAFgA`,
		``:                                                          ``,
		// SR-10 forms from the review PoC.
		`mysql -u root -pS3cretPass db`:                               `mysql -u root -p[REDACTED] db`,
		`mysql -u root -p S3cretPass db`:                              `mysql -u root -p [REDACTED] db`,
		`curl -u admin:S3cretPass https://x`:                          `curl -u admin:[REDACTED] https://x`,
		`curl -H "Authorization: Bearer eyJhbGciOi.S3cret" https://x`: `curl -H "Authorization: Bearer [REDACTED]" https://x`,
		`net use \\srv\c$ S3cretPass /user:corp\admin`:                `net use \\srv\c$ [REDACTED] /user:corp\admin`,
		`psql postgresql://app:S3cretPass@db/app`:                     `psql postgresql://app:[REDACTED]@db/app`,
		`sshpass -p S3cretPass ssh host`:                              `sshpass -p [REDACTED] ssh host`,
		`cmdkey /add:srv /user:admin /pass:S3cretPass`:                `cmdkey /add:srv /user:admin /pass:[REDACTED]`,
		`schtasks /create /ru admin /rp S3cretPass /tn x /tr y`:       `schtasks /create /ru admin /rp [REDACTED] /tn x /tr y`,
		`az login --service-principal -u id -p S3cretPass`:            `az login --service-principal -u id -p [REDACTED]`,
		`tool --key ghp_abcdefghijklmnopqrstuvwxyz0123456789`:         `tool --key [REDACTED]`,
		`aws configure set aws_access_key_id AKIAABCDEFGHIJKLMNOP`:    `aws configure set aws_access_key_id [REDACTED]`,
		// Benign lines stay as they are.
		`ssh -p 2222 host`:                       `ssh -p 2222 host`,
		`psql -p 5432 -U app db`:                 `psql -p 5432 -U app db`,
		`git clone https://github.com/org/repo`:  `git clone https://github.com/org/repo`,
		`net use Z: \\srv\share /persistent:yes`: `net use Z: \\srv\share /persistent:yes`,
		`robocopy C:\a D:\b /mir`:                `robocopy C:\a D:\b /mir`,
	}
	for in, want := range cases {
		if got := RedactCommandLine(in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
}

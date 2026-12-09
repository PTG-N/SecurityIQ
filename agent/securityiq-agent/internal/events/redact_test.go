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
	}
	for in, want := range cases {
		if got := RedactCommandLine(in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
}

package module

import "testing"

func TestValidLoopbackRedirect(t *testing.T) {
	for u, want := range map[string]bool{
		"http://127.0.0.1:3128/signin/callback": true,
		"http://[::1]:3128/signin/callback":     true,
		"https://127.0.0.1:3128/cb":             false,
		"http://localhost:3128/cb":              false,
		"http://10.0.0.1:3128/cb":               false,
		"http://127.0.0.1/cb":                   false,
		"http://127.0.0.1:3128/cb?x=1":          false,
		"http://u@127.0.0.1:3128/cb":            false,
		"http://127.0.0.1:3128":                 false,
		"http://127.0.0.1:99999/cb":             false,
		"http://127.0.0.1.evil.example:80/cb":   false,
	} {
		if got := ValidLoopbackRedirect(u); got != want {
			t.Errorf("%s: got %v want %v", u, got, want)
		}
	}
}

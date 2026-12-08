//go:build windows

package identity

import "testing"

func TestDPAPIRoundTrip(t *testing.T) {
	sealed, err := dpapi{}.Protect([]byte("secret key material"))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := dpapi{}.Unprotect(sealed)
	if err != nil || string(plain) != "secret key material" {
		t.Fatalf("round trip: %q %v", plain, err)
	}
}

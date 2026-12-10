package controlplane

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
)

// ErrNoCAPin means no control-plane CA was configured. The agent never falls
// back to the operating system's roots: the command key is learned at
// enrolment, so whoever the agent trusts then controls the device
// (security review SR-05).
var ErrNoCAPin = errors.New("a pinned control-plane CA is required (--ca or ca_file); the system roots are never used")

// CheckServerURL accepts only an absolute https:// URL with a host.
func CheckServerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("server URL: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("server URL %q: only https:// URLs are allowed", raw)
	}
	if u.User != nil {
		return fmt.Errorf("server URL %q: user information is not allowed", raw)
	}
	return nil
}

// TrustConfig is the TLS client configuration for every connection to the
// control plane: https only, the pinned CA only, at least minVersion.
// insecure is refused unless the binary was built with the devtls tag
// (devtls_on.go); a release build cannot skip verification at all.
func TrustConfig(serverURL string, roots *x509.CertPool, insecure bool, minVersion uint16) (*tls.Config, error) {
	if err := CheckServerURL(serverURL); err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: minVersion, RootCAs: roots}
	if err := applyDevTLS(cfg, insecure); err != nil {
		return nil, err
	}
	if roots == nil && !insecure {
		return nil, ErrNoCAPin
	}
	return cfg, nil
}

// NoRedirects is http.Client.CheckRedirect for every agent client: a
// redirect is never followed, so a 307/308 cannot move a signed request to
// another host or to plain http (SR-16).
func NoRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// LoadCA reads the PEM file pinning the control-plane CA. An empty path is
// ErrNoCAPin.
func LoadCA(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, ErrNoCAPin
	}
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("control-plane CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("control-plane CA: no certificates in %s", path)
	}
	return roots, nil
}

//go:build devtls

package controlplane

import "crypto/tls"

// DevTLS reports whether this binary may skip TLS verification. Only
// development builds (go build -tags devtls) can; never ship one.
const DevTLS = true

func applyDevTLS(cfg *tls.Config, insecure bool) error {
	if insecure {
		cfg.InsecureSkipVerify = true
	}
	return nil
}

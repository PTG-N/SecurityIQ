//go:build !devtls

package controlplane

import (
	"crypto/tls"
	"errors"
)

// DevTLS reports whether this binary may skip TLS verification. Release
// builds never can.
const DevTLS = false

func applyDevTLS(_ *tls.Config, insecure bool) error {
	if insecure {
		return errors.New("TLS verification cannot be disabled: this build has no devtls tag")
	}
	return nil
}

package software

import (
	"errors"
	"fmt"
	"strings"

	"github.com/securityiq/agent/internal/modules/patch/lockedfile"
)

// Agent-side checks for security review SR-08: the catalogue manifest is
// typed by whoever uploaded the package, so before msiexec runs the agent
// asks the package itself who signed it and what its ProductCode is.

// MSIProperties are values read from the package's Property table.
type MSIProperties struct {
	ProductCode    string
	ProductName    string
	ProductVersion string
	Manufacturer   string
}

// PackageChecker reads what a package says about itself through the
// write-locked handle. The production implementation is Windows only
// (verify_windows.go); tests substitute a fake.
type PackageChecker interface {
	// Signature runs WinVerifyTrust on the package. An error means the
	// check itself could not run; the caller refuses.
	Signature(f *lockedfile.File) (PackageSignature, error)
	// MSIProperties reads the Property table of an MSI package.
	MSIProperties(f *lockedfile.File) (MSIProperties, error)
}

// publisherPolicy is the part of the software policy that governs package
// trust.
type publisherPolicy struct {
	RequireSigned bool
	Allowed       []string
}

func (c Config) publisherPolicy() publisherPolicy {
	p := publisherPolicy{RequireSigned: true, Allowed: c.AllowedPublishers}
	if c.RequireSignedPackages != nil {
		p.RequireSigned = *c.RequireSignedPackages
	}
	return p
}

// decidePublisher decides whether a package may be installed given its
// verified signature, the publisher its signed manifest claims, and policy.
// Comparisons are exact (case and spaces count): the signer CN is the one
// fact here that the uploader cannot type.
//
//   - An invalid signature is always refused, whatever the policy.
//   - An unsigned package is refused when signatures are required (the
//     default), when the manifest claims a publisher, or when
//     allowed_publishers is set; nothing could confirm any of those.
//   - A valid signature with no subject CN is refused.
//   - When the manifest names a publisher, the signer CN must equal it.
//   - When allowed_publishers is non-empty, the signer CN must be in it.
func decidePublisher(sig PackageSignature, manifestPublisher string, p publisherPolicy) error {
	switch sig.Status {
	case SigValid:
		if strings.TrimSpace(sig.Signer) == "" {
			return errors.New("the package signature verified but its signer has no subject CN")
		}
	case SigUnsigned:
		switch {
		case p.RequireSigned:
			return fmt.Errorf("the package is not signed and software.require_signed_packages is on (%s)", sig.Reason)
		case manifestPublisher != "":
			return fmt.Errorf("the manifest names publisher %q but the package is not signed, so nothing confirms it", manifestPublisher)
		case len(p.Allowed) > 0:
			return errors.New("the package is not signed and software.allowed_publishers is set")
		}
		return nil
	default:
		reason := sig.Reason
		if reason == "" {
			reason = "no reason given"
		}
		return fmt.Errorf("the package signature is not valid: %s", reason)
	}
	if manifestPublisher != "" && sig.Signer != manifestPublisher {
		return fmt.Errorf("the package is signed by %q, not by %q as its manifest says", sig.Signer, manifestPublisher)
	}
	if len(p.Allowed) > 0 {
		for _, a := range p.Allowed {
			if a == sig.Signer {
				return nil
			}
		}
		return fmt.Errorf("signer %q is not in software.allowed_publishers", sig.Signer)
	}
	return nil
}

// checkMSIProperties compares the package's own ProductCode with the one the
// manifest declares. The ProductCode recorded for UNINSTALL_SOFTWARE is the
// package's, so a manifest cannot point an uninstall at another product.
func checkMSIProperties(manifestCode string, props MSIProperties) error {
	if !productCodeRe.MatchString(props.ProductCode) {
		return fmt.Errorf("the package has no valid ProductCode (%q)", props.ProductCode)
	}
	if !strings.EqualFold(props.ProductCode, manifestCode) {
		return fmt.Errorf("the package's ProductCode %s does not match the manifest's %s", props.ProductCode, manifestCode)
	}
	return nil
}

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

// errNoAllowedPublishers is the refusal when the policy names no publisher
// (security review SR2-07): with no allow-list, any code-signing
// certificate would do, so INSTALL_SOFTWARE fails closed.
const errNoAllowedPublishers = "software.allowed_publishers is empty: INSTALL_SOFTWARE is refused until the software policy names the allowed publishers " +
	"(cn:<exact signer CN>, sha256:<leaf certificate SHA-256> or ca-sha256:<issuing CA certificate SHA-256>)"

// decidePublisher decides whether a package may be installed given its
// verified signature, the publisher its signed manifest claims, and policy.
// It returns the allowed_publishers entry that matched.
//
//   - An invalid signature is always refused, whatever the policy.
//   - An empty allowed_publishers refuses every install (SR2-07).
//   - An unsigned package is refused: nothing could match an entry.
//   - A valid signature whose leaf subject has no CN, several CNs, or a CN
//     that checkCN refuses (control characters, mixed scripts) is refused.
//   - When the manifest names a publisher, the signer CN must equal it.
//   - The signature must match an entry: cn: by exact CN, sha256: by the
//     leaf thumbprint, ca-sha256: by a non-leaf certificate of the chain.
//     A non-ASCII CN is accepted only through an explicit cn: or sha256:
//     entry, never through a CA pin alone.
func decidePublisher(sig PackageSignature, manifestPublisher string, p publisherPolicy) (string, error) {
	if sig.Status != SigValid && sig.Status != SigUnsigned {
		reason := sig.Reason
		if reason == "" {
			reason = "no reason given"
		}
		return "", fmt.Errorf("the package signature is not valid: %s", reason)
	}
	if len(p.Allowed) == 0 {
		return "", errors.New(errNoAllowedPublishers)
	}
	pins, err := parsePublishers(p.Allowed)
	if err != nil {
		return "", fmt.Errorf("software policy: %v", err)
	}
	if sig.Status == SigUnsigned {
		if p.RequireSigned {
			return "", fmt.Errorf("the package is not signed and software.require_signed_packages is on (%s)", sig.Reason)
		}
		return "", fmt.Errorf("the package is not signed, so it cannot match software.allowed_publishers (%s)", sig.Reason)
	}
	switch {
	case strings.TrimSpace(sig.Signer) == "":
		return "", errors.New("the package signature verified but its signer has no subject CN")
	case sig.SignerCNCount > 1:
		return "", fmt.Errorf("the signer certificate's subject has %d CN values; refusing an ambiguous signer", sig.SignerCNCount)
	}
	if err := checkCN(sig.Signer); err != nil {
		return "", fmt.Errorf("the signer CN %q is refused: %v", sig.Signer, err)
	}
	if manifestPublisher != "" && sig.Signer != manifestPublisher {
		return "", fmt.Errorf("the package is signed by %q, not by %q as its manifest says", sig.Signer, manifestPublisher)
	}
	pin, ok := matchPin(sig, pins)
	if !ok {
		return "", fmt.Errorf("signer %q (leaf sha256:%s) is not in software.allowed_publishers", sig.Signer, sig.leafHex())
	}
	if pin.kind == pinCA && !isASCII(sig.Signer) {
		return "", fmt.Errorf("signer CN %q is not ASCII: list it explicitly as cn: or pin its sha256: thumbprint", sig.Signer)
	}
	return pin.raw, nil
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

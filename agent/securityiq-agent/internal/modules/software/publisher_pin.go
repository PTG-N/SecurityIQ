package software

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Publisher pins for software.allowed_publishers (security review SR2-07).
//
//	cn:<exact CN>          the leaf signer's subject CN, byte for byte
//	sha256:<64 hex>        SHA-256 of the leaf (signing) certificate's DER
//	ca-sha256:<64 hex>     SHA-256 of an intermediate or root certificate in
//	                       the chain WinVerifyTrust verified (not the leaf)
//	<anything else>        an exact CN, as before (compatibility)
//
// CN comparison is exact bytes, not Unicode NFC: the standard library has no
// normalisation tables and the agent takes no third-party modules. Exact
// comparison can only refuse a CN spelt with another normal form, never
// accept a different one, and checkCN refuses combining marks, so a
// decomposed spelling cannot even be listed.

type pinKind int

const (
	pinCN pinKind = iota
	pinLeaf
	pinCA
)

// Prefixes of allowed_publishers entries.
const (
	prefixCN       = "cn:"
	prefixLeaf     = "sha256:"
	prefixCA       = "ca-sha256:"
	maxChainCerts  = 16
	maxCertDERSize = 64 << 10
	maxCNLength    = 256
)

type publisherPin struct {
	kind pinKind
	cn   string
	sum  [32]byte
	raw  string
}

func (p publisherPin) String() string { return p.raw }

// parsePublisher parses one allowed_publishers entry.
func parsePublisher(s string) (publisherPin, error) {
	var kind pinKind
	var rest string
	switch {
	case strings.HasPrefix(s, prefixCA):
		kind, rest = pinCA, s[len(prefixCA):]
	case strings.HasPrefix(s, prefixLeaf):
		kind, rest = pinLeaf, s[len(prefixLeaf):]
	case strings.HasPrefix(s, prefixCN):
		kind, rest = pinCN, s[len(prefixCN):]
	default:
		kind, rest = pinCN, s
	}
	p := publisherPin{kind: kind, raw: s}
	if kind == pinCN {
		if err := checkCN(rest); err != nil {
			return p, fmt.Errorf("allowed_publishers entry %q: %v", s, err)
		}
		p.cn = rest
		return p, nil
	}
	b, err := hex.DecodeString(rest)
	if err != nil || len(b) != sha256.Size {
		return p, fmt.Errorf("allowed_publishers entry %q: a thumbprint must be 64 hex digits (SHA-256 of the certificate)", s)
	}
	copy(p.sum[:], b)
	return p, nil
}

func parsePublishers(list []string) ([]publisherPin, error) {
	out := make([]publisherPin, 0, len(list))
	for _, s := range list {
		p, err := parsePublisher(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// checkCN refuses a CN that cannot be compared safely: invalid UTF-8,
// control, format (zero-width, bidi) or private-use characters, combining
// marks, non-ASCII spaces, leading or trailing spaces, or letters from more
// than one script (Latin "M" with Cyrillic "М" and the like).
func checkCN(cn string) error {
	switch {
	case cn == "":
		return errors.New("empty CN")
	case len(cn) > maxCNLength:
		return fmt.Errorf("CN longer than %d bytes", maxCNLength)
	case !utf8.ValidString(cn):
		return errors.New("CN is not valid UTF-8")
	case strings.TrimSpace(cn) != cn:
		return errors.New("CN has leading or trailing spaces")
	}
	for _, r := range cn {
		switch {
		case r == utf8.RuneError:
			return errors.New("CN is not valid UTF-8")
		case unicode.IsControl(r):
			return fmt.Errorf("CN contains control character U+%04X", r)
		case unicode.Is(unicode.Cf, r), unicode.Is(unicode.Co, r):
			return fmt.Errorf("CN contains invisible or private-use character U+%04X", r)
		case unicode.Is(unicode.Mn, r), unicode.Is(unicode.Me, r):
			return fmt.Errorf("CN contains combining mark U+%04X (cannot be compared without Unicode normalisation)", r)
		case unicode.IsSpace(r) && r != ' ':
			return fmt.Errorf("CN contains non-ASCII space U+%04X", r)
		}
	}
	if s := cnScripts(cn); len(s) > 1 {
		return fmt.Errorf("CN mixes scripts (%s) and may be confusable", strings.Join(s, ", "))
	}
	return nil
}

// cnScripts lists the scripts of the letters and digits in s, ignoring
// Common and Inherited. Han with Hiragana/Katakana (Japanese), Hangul
// (Korean) or Bopomofo counts as one writing system.
func cnScripts(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range s {
		if r < 0x80 {
			if unicode.IsLetter(r) {
				if !seen["Latin"] {
					seen["Latin"] = true
					out = append(out, "Latin")
				}
			}
			continue
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			continue
		}
		name := ""
		for n, tab := range unicode.Scripts {
			if n == "Common" || n == "Inherited" {
				continue
			}
			if unicode.Is(tab, r) {
				name = n
				break
			}
		}
		if name == "" {
			continue // Common or Inherited (e.g. the Katakana length mark)
		}
		switch name {
		case "Han", "Hiragana", "Katakana", "Hangul", "Bopomofo":
			name = "CJK"
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// ChainCert is one certificate of the chain WinVerifyTrust verified.
type ChainCert struct {
	SHA256 [32]byte
}

var oidCommonName = asn1.ObjectIdentifier{2, 5, 4, 3}

// signerFromChain reads the signer facts from the DER certificates of the
// verified chain, leaf first, as WinVerifyTrust built it. It returns the
// leaf's subject CN, how many CN attributes the subject has, and every
// certificate's SHA-256 thumbprint. Any malformed input is an error, and
// the caller refuses.
func signerFromChain(ders [][]byte) (cn string, cnCount int, chain []ChainCert, err error) {
	if len(ders) == 0 {
		return "", 0, nil, errors.New("the verified chain is empty")
	}
	if len(ders) > maxChainCerts {
		return "", 0, nil, fmt.Errorf("the verified chain has %d certificates (at most %d)", len(ders), maxChainCerts)
	}
	for i, d := range ders {
		if len(d) == 0 || len(d) > maxCertDERSize {
			return "", 0, nil, fmt.Errorf("certificate %d of the chain has an unexpected size %d", i, len(d))
		}
		chain = append(chain, ChainCert{SHA256: sha256.Sum256(d)})
	}
	leaf, err := x509.ParseCertificate(ders[0])
	if err != nil {
		return "", 0, nil, fmt.Errorf("cannot parse the signer certificate: %v", err)
	}
	for _, a := range leaf.Subject.Names {
		if !a.Type.Equal(oidCommonName) {
			continue
		}
		cnCount++
		v, ok := a.Value.(string)
		if !ok {
			return "", 0, nil, errors.New("the signer CN is not a string")
		}
		if cnCount == 1 {
			cn = v
		}
	}
	return cn, cnCount, chain, nil
}

// matchPin returns the first pin that the signature satisfies.
func matchPin(sig PackageSignature, pins []publisherPin) (publisherPin, bool) {
	for _, p := range pins {
		switch p.kind {
		case pinCN:
			if p.cn == sig.Signer {
				return p, true
			}
		case pinLeaf:
			if len(sig.Chain) > 0 && sig.Chain[0].SHA256 == p.sum {
				return p, true
			}
		case pinCA:
			for _, c := range sig.Chain[min(1, len(sig.Chain)):] {
				if c.SHA256 == p.sum {
					return p, true
				}
			}
		}
	}
	return publisherPin{}, false
}

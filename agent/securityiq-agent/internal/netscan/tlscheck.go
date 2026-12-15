package netscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// The TLS checks never trust the target and never skip verification
// (rule 4): every handshake verifies against an EMPTY root pool, so it
// cannot succeed. A handshake that gets as far as certificate verification
// proves the server accepted the offered version and cipher suites, and the
// verification error (tls.CertificateVerificationError) carries the
// certificates the server presented. Nothing is sent over these
// connections after the handshake.

var tlsVersions = []struct {
	v    uint16
	name string
}{
	{tls.VersionTLS10, "TLS 1.0"}, {tls.VersionTLS11, "TLS 1.1"}, {tls.VersionTLS12, "TLS 1.2"}, {tls.VersionTLS13, "TLS 1.3"},
}

// weakSuiteGroups are offered one group at a time (TLS 1.0-1.2).
var weakSuiteGroups = []struct {
	name   string
	suites []uint16
}{
	{"RC4", []uint16{tls.TLS_RSA_WITH_RC4_128_SHA, tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA, tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA}},
	{"3DES", []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA}},
}

// TLSReport is what the TLS checks learned about one port.
type TLSReport struct {
	Versions   []string
	WeakSuites []string
	Chain      []*x509.Certificate
}

// tlsAttempt runs one handshake. accepted means the server got as far as
// sending its certificate for this version and these suites.
func tlsAttempt(ctx context.Context, p *Prober, host netip.Addr, port int, sni string, minV, maxV uint16, suites []uint16) (accepted bool, chain []*x509.Certificate, err error) {
	c, err := p.DialTCP(ctx, host, port, "tls.handshake")
	if err != nil {
		return false, nil, err
	}
	defer c.Close()
	name := sni
	if name == "" {
		name = host.String()
	}
	cfg := &tls.Config{
		ServerName:   name,
		RootCAs:      x509.NewCertPool(), // empty: nothing verifies
		MinVersion:   minV,
		MaxVersion:   maxV,
		CipherSuites: suites,
	}
	tc := tls.Client(c, cfg)
	herr := tc.HandshakeContext(ctx)
	var verr *tls.CertificateVerificationError
	if errors.As(herr, &verr) {
		return true, verr.UnverifiedCertificates, nil
	}
	if herr == nil {
		// Cannot happen with an empty pool; treat as accepted and keep the chain.
		return true, tc.ConnectionState().PeerCertificates, nil
	}
	return false, nil, herr
}

// probeTLS reports the versions and weak suites a port accepts, and the
// certificate chain it presents. ok is false when no version worked.
func probeTLS(ctx context.Context, p *Prober, host netip.Addr, port int, sni string) (TLSReport, bool) {
	var r TLSReport
	for _, v := range tlsVersions {
		acc, chain, err := tlsAttempt(ctx, p, host, port, sni, v.v, v.v, nil)
		if errors.Is(err, ErrWindowClosed) || errors.Is(err, ErrOutOfScope) || ctx.Err() != nil {
			break
		}
		if acc {
			r.Versions = append(r.Versions, v.name)
			if len(chain) > 0 && (len(r.Chain) == 0 || v.v == tls.VersionTLS12) {
				r.Chain = chain
			}
		}
		if err != nil && isNotTLS(err) && len(r.Versions) == 0 && v.v == tls.VersionTLS12 {
			break // plain-text service: stop before the TLS 1.3 attempt
		}
	}
	if len(r.Versions) == 0 {
		return r, false
	}
	legacyOK := false
	for _, v := range r.Versions {
		if v != "TLS 1.3" {
			legacyOK = true
		}
	}
	if legacyOK {
		for _, g := range weakSuiteGroups {
			if acc, _, _ := tlsAttempt(ctx, p, host, port, sni, tls.VersionTLS10, tls.VersionTLS12, g.suites); acc {
				r.WeakSuites = append(r.WeakSuites, g.name)
			}
		}
	}
	return r, true
}

func isNotTLS(err error) bool {
	var rh tls.RecordHeaderError
	return errors.As(err, &rh) || errors.Is(err, net.ErrClosed) || strings.Contains(err.Error(), "first record does not look like a TLS handshake")
}

// tlsFindings turns a report into findings. name is the host name the job
// targeted ("" for an address).
func tlsFindings(host string, port int, service, name string, r TLSReport, now time.Time) []Finding {
	var out []Finding
	add := func(id, title, sev, evidence, fix string) {
		out = append(out, Finding{Host: host, Port: port, Type: TypeMisconfiguration, CheckID: id, Title: title,
			Severity: sev, Service: service, Evidence: clip(evidence, 300), Remediation: fix})
	}
	var legacy []string
	for _, v := range r.Versions {
		if v == "TLS 1.0" || v == "TLS 1.1" {
			legacy = append(legacy, v)
		}
	}
	if len(legacy) > 0 {
		add("tls.legacy_protocol", "Legacy TLS versions are enabled", SevMedium,
			"accepted: "+strings.Join(legacy, ", "), "Disable TLS 1.0 and 1.1; allow TLS 1.2 and 1.3 only.")
	}
	if len(r.WeakSuites) > 0 {
		add("tls.weak_cipher", "Weak TLS cipher suites are accepted", SevMedium,
			"accepted: "+strings.Join(r.WeakSuites, ", "), "Remove RC4 and 3DES cipher suites from the server configuration.")
	}
	if len(r.Chain) == 0 {
		return out
	}
	leaf := r.Chain[0]
	subject := leaf.Subject.String()
	switch {
	case now.After(leaf.NotAfter):
		add("tls.cert_expired", "TLS certificate has expired", SevHigh,
			fmt.Sprintf("%s expired %s", subject, leaf.NotAfter.UTC().Format(time.RFC3339)), "Renew the certificate.")
	case now.Before(leaf.NotBefore):
		add("tls.cert_not_yet_valid", "TLS certificate is not yet valid", SevMedium,
			fmt.Sprintf("%s valid from %s", subject, leaf.NotBefore.UTC().Format(time.RFC3339)), "Check the certificate dates and the server clock.")
	case leaf.NotAfter.Sub(now) < 30*24*time.Hour:
		add("tls.cert_expiring", "TLS certificate expires within 30 days", SevLow,
			fmt.Sprintf("%s expires %s", subject, leaf.NotAfter.UTC().Format(time.RFC3339)), "Renew the certificate before it expires.")
	}
	if isSelfSigned(leaf) {
		add("tls.self_signed", "TLS certificate is self-signed", SevMedium,
			"issuer equals subject and the certificate verifies with its own key: "+subject,
			"Use a certificate issued by the internal or a public CA.")
	}
	want := name
	if want == "" {
		want = host
	}
	if err := leaf.VerifyHostname(want); err != nil {
		sev := SevLow
		if name != "" {
			sev = SevMedium
		}
		add("tls.hostname_mismatch", "TLS certificate does not match the host", sev,
			fmt.Sprintf("%s not in certificate names %v %v", want, leaf.DNSNames, leaf.IPAddresses), "Issue a certificate that names the service.")
	}
	if weak, why := weakKey(leaf); weak {
		add("tls.weak_key", "TLS certificate uses a weak key", SevMedium, why, "Re-issue with RSA 2048+ or ECDSA P-256+.")
	}
	switch leaf.SignatureAlgorithm {
	case x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1, x509.MD2WithRSA:
		add("tls.weak_signature", "TLS certificate is signed with a weak hash", SevMedium,
			"signature algorithm "+leaf.SignatureAlgorithm.String(), "Re-issue the certificate with SHA-256 or better.")
	}
	return out
}

func isSelfSigned(c *x509.Certificate) bool {
	if string(c.RawIssuer) != string(c.RawSubject) {
		return false
	}
	return c.CheckSignatureFrom(c) == nil || c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func weakKey(c *x509.Certificate) (bool, string) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return true, fmt.Sprintf("RSA %d-bit key", k.N.BitLen())
		}
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize < 256 {
			return true, fmt.Sprintf("ECDSA %d-bit key", k.Curve.Params().BitSize)
		}
	case ed25519.PublicKey:
	}
	return false, ""
}

// pinnedTLSConfig trusts exactly one certificate, the leaf the TLS check
// just saw, for the HTTPS checks. Verification is NOT skipped: the
// connection only completes if the server presents that same leaf, for a
// name in it, within its validity (Time is set inside it so an expired
// certificate can still be inspected; expiry is reported by the TLS check).
// nil when the leaf names nothing to verify against.
func pinnedTLSConfig(leaf *x509.Certificate, wantName string) *tls.Config {
	if leaf == nil {
		return nil
	}
	name := ""
	if wantName != "" && leaf.VerifyHostname(wantName) == nil {
		name = wantName
	} else if len(leaf.DNSNames) > 0 {
		name = leaf.DNSNames[0]
	} else if len(leaf.IPAddresses) > 0 {
		name = leaf.IPAddresses[0].String()
	}
	if name == "" || strings.Contains(name, "*") {
		return nil
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	mid := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)
	return &tls.Config{
		ServerName: name,
		RootCAs:    pool,
		MinVersion: tls.VersionTLS10,
		Time:       func() time.Time { return mid },
	}
}

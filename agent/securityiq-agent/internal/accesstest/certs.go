// Package accesstest builds throw-away certificates for private-access
// tests: a device CA with Ed25519 device certificates (as the control plane
// issues them at enrolment) and self-signed gateway server certificates (as
// accessgw generates at registration). Test use only; nothing here is
// trusted by a real agent.
package accesstest

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"time"
)

// CA is a device CA.
type CA struct {
	Cert *x509.Certificate
	Key  ed25519.PrivateKey
	PEM  []byte
}

// Device is one enrolled device: its key and its certificate chain (leaf
// then CA, PEM), as stored in controlplane.json.
type Device struct {
	ID        string
	Key       ed25519.PrivateKey
	ChainPEM  []byte
	Leaf      *x509.Certificate
	CertSHA   string // lowercase hex SHA-256 of the leaf DER
	TLSCert   tls.Certificate
	CAPEMOnly []byte
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	return n
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// NewCA makes a device CA.
func NewCA() *CA {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "test device CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, key)
	if err != nil {
		panic(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &CA{Cert: c, Key: key, PEM: pemCert(der)}
}

// Device issues a client certificate with CN = id.
func (ca *CA) Device(id string) *Device {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: id},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, pub, ca.Key)
	if err != nil {
		panic(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	sum := sha256.Sum256(der)
	return &Device{
		ID: id, Key: key, ChainPEM: append(pemCert(der), ca.PEM...), Leaf: leaf, CertSHA: hex.EncodeToString(sum[:]),
		TLSCert:   tls.Certificate{Certificate: [][]byte{der, ca.Cert.Raw}, PrivateKey: key, Leaf: leaf},
		CAPEMOnly: ca.PEM,
	}
}

// Gateway is a self-signed gateway server certificate.
type Gateway struct {
	PEM     []byte
	TLSCert tls.Certificate
}

// NewGateway makes a self-signed ECDSA P-256 server certificate for names
// (DNS names or IP literals).
func NewGateway(names ...string) *Gateway {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: names[0]},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return &Gateway{PEM: pemCert(der), TLSCert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}
}

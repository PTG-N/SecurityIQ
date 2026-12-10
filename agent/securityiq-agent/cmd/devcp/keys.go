package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/sigkey"
)

// Key material in the state directory. Every file is written 0600 and is
// only ever generated here: devcp has no endpoint that accepts a key.
const (
	caCertFile     = "ca.pem"
	caKeyFile      = "ca-key.pem"
	serverCertFile = "server.pem"
	serverKeyFile  = "server-key.pem"
	commandKeyFile = "command-key.pem"
	// A rotation started by `devcp rotate-key` (rotate.go): the new key and
	// its not_before. command-key.pem stays the key that signs rotations
	// until the next rotate-key promotes the new key into it.
	nextKeyFile  = "command-key-next.pem"
	rotationFile = "command-key-rotation.json"
)

// keyset is the test control plane's CA (which issues both the server
// certificate and device client certificates) and its command key.
type keyset struct {
	caCert    *x509.Certificate
	caKey     *ecdsa.PrivateKey
	caPEM     []byte
	serverTLS tls.Certificate
	// cmd is the command key that was current before any pending rotation
	// (and that signs rotation messages).
	cmd       crypto.Signer // ed25519.PrivateKey or *ecdsa.PrivateKey
	cmdPub    []byte        // its public key in the command_public_key encoding
	verifyKey sigkey.PublicKey

	dir string
	now func() time.Time
	mu  sync.Mutex
	rot *devRotation // set by rotate-key (rotate.go)
}

// alg returns "Ed25519" or "ES256".
func (k *keyset) alg() string { return k.verifyKey.Algorithm() }

// sign signs msg with the command key in force now: the new key from a
// rotation's not_before on, otherwise cmd.
func (k *keyset) sign(msg []byte) ([]byte, error) {
	signer, _, _ := k.active()
	return signWith(signer, msg)
}

// signWith signs msg: Ed25519, or ES256 as 64-byte r||s (the Azure Key
// Vault form; docs/agent/WIRE.md "Signing keys").
func signWith(signer crypto.Signer, msg []byte) ([]byte, error) {
	switch p := signer.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(p, msg), nil
	case *ecdsa.PrivateKey:
		h := sha256.Sum256(msg)
		r, s, err := ecdsa.Sign(rand.Reader, p, h[:])
		if err != nil {
			return nil, err
		}
		// Low S (s <= n/2), the form the agent may require later (SR-21).
		if half := new(big.Int).Rsh(p.Curve.Params().N, 1); s.Cmp(half) > 0 {
			s.Sub(p.Curve.Params().N, s)
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out, nil
	}
	return nil, errors.New("unsupported command key")
}

// loadOrCreateKeys loads the key material from dir, generating whatever is
// missing. The server certificate is reissued when it lacks one of hosts or
// is close to expiry.
func loadOrCreateKeys(dir, alg string, hosts []string, out io.Writer) (*keyset, error) {
	if alg != "p256" && alg != "ed25519" {
		return nil, fmt.Errorf("-key must be p256 or ed25519, not %q", alg)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	k := &keyset{dir: dir, now: time.Now}

	// CA.
	if fileExists(filepath.Join(dir, caCertFile)) {
		cert, key, err := loadCA(dir)
		if err != nil {
			return nil, err
		}
		k.caCert, k.caKey = cert, key
	} else {
		cert, key, err := newCA()
		if err != nil {
			return nil, err
		}
		if err := writePEM(filepath.Join(dir, caKeyFile), "PRIVATE KEY", mustPKCS8(key)); err != nil {
			return nil, err
		}
		if err := writePEM(filepath.Join(dir, caCertFile), "CERTIFICATE", cert.Raw); err != nil {
			return nil, err
		}
		k.caCert, k.caKey = cert, key
		fmt.Fprintf(out, "generated test CA            %s\n", filepath.Join(dir, caCertFile))
	}
	k.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: k.caCert.Raw})

	// Server certificate.
	names := append([]string{"localhost", "127.0.0.1", "::1"}, hosts...)
	srv, err := tls.LoadX509KeyPair(filepath.Join(dir, serverCertFile), filepath.Join(dir, serverKeyFile))
	if err != nil || !serverCertOK(srv, k.caCert, names) {
		srv, err = newServerCert(k.caCert, k.caKey, names)
		if err != nil {
			return nil, err
		}
		if err := writePEM(filepath.Join(dir, serverKeyFile), "PRIVATE KEY", mustPKCS8(srv.PrivateKey)); err != nil {
			return nil, err
		}
		if err := writePEM(filepath.Join(dir, serverCertFile), "CERTIFICATE", srv.Certificate[0]); err != nil {
			return nil, err
		}
		fmt.Fprintf(out, "generated server certificate for %v\n", names)
	}
	k.serverTLS = srv

	// Command key.
	path := filepath.Join(dir, commandKeyFile)
	if fileExists(path) {
		signer, err := readPrivateKey(path)
		if err != nil {
			return nil, fmt.Errorf("command key: %w", err)
		}
		k.cmd = signer
		have := "p256"
		if _, ok := signer.(ed25519.PrivateKey); ok {
			have = "ed25519"
		}
		if have != alg {
			return nil, fmt.Errorf("the command key in %s is %s, not %s; enrolled agents pin it, so it is never replaced: "+
				"use -key %s, or delete the state directory and re-enrol every agent", dir, have, alg, have)
		}
	} else {
		if k.cmd, err = newCommandKey(alg); err != nil {
			return nil, err
		}
		if err := writePEM(path, "PRIVATE KEY", mustPKCS8(k.cmd)); err != nil {
			return nil, err
		}
		fmt.Fprintf(out, "generated %s command key    %s\n", alg, path)
	}
	if k.cmdPub, err = publicKeyBytes(k.cmd); err != nil {
		return nil, fmt.Errorf("command key: %w", err)
	}
	if k.verifyKey, err = sigkey.Parse(k.cmdPub); err != nil {
		return nil, fmt.Errorf("command key: %w", err)
	}
	if k.rot, err = loadRotation(dir, alg); err != nil {
		return nil, err
	}
	// Self-check: what we sign must verify the way the agent verifies it.
	sig, err := signWith(k.cmd, []byte("devcp self-check"))
	if err != nil || !k.verifyKey.Verify([]byte("devcp self-check"), sig) {
		return nil, errors.New("command key self-check failed")
	}
	return k, nil
}

// publicKeyBytes is the command_public_key encoding of a signer: 32 raw
// bytes for Ed25519, DER SubjectPublicKeyInfo for P-256.
func publicKeyBytes(signer crypto.Signer) ([]byte, error) {
	switch p := signer.(type) {
	case ed25519.PrivateKey:
		return append([]byte(nil), p.Public().(ed25519.PublicKey)...), nil
	case *ecdsa.PrivateKey:
		return x509.MarshalPKIXPublicKey(&p.PublicKey)
	}
	return nil, errors.New("unsupported key type")
}

// newCommandKey generates a command key of the given type.
func newCommandKey(alg string) (crypto.Signer, error) {
	if alg == "ed25519" {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	}
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func newCA() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: "SecurityIQ devcp TEST CA - not for production", Organization: []string{"SecurityIQ test"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		IsCA:         true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

func loadCA(dir string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(filepath.Join(dir, caCertFile))
	if err != nil {
		return nil, nil, err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, nil, errors.New("ca.pem holds no certificate")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	signer, err := readPrivateKey(filepath.Join(dir, caKeyFile))
	if err != nil {
		return nil, nil, fmt.Errorf("CA key: %w", err)
	}
	key, ok := signer.(*ecdsa.PrivateKey)
	if !ok || !key.PublicKey.Equal(cert.PublicKey) {
		return nil, nil, errors.New("CA key does not match ca.pem")
	}
	if time.Now().After(cert.NotAfter) {
		return nil, nil, errors.New("the test CA has expired: delete the state directory and re-enrol")
	}
	return cert, key, nil
}

func newServerCert(ca *x509.Certificate, caKey *ecdsa.PrivateKey, names []string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: "devcp test control plane"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(0, 3, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// serverCertOK reports whether c chains to ca, covers every name and has
// more than a week left.
func serverCertOK(c tls.Certificate, ca *x509.Certificate, names []string) bool {
	if len(c.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil || leaf.CheckSignatureFrom(ca) != nil || time.Until(leaf.NotAfter) < 7*24*time.Hour {
		return false
	}
	for _, n := range names {
		if leaf.VerifyHostname(n) != nil {
			return false
		}
	}
	return true
}

// issueClientCert signs a device CSR's key with the CA, CN = device id.
func (k *keyset) issueClientCert(deviceID string, pub ed25519.PublicKey) ([]byte, time.Time, error) {
	notAfter := time.Now().Add(30 * 24 * time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: deviceID, Organization: []string{"SecurityIQ devcp test device"}},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, k.caCert, pub, k.caKey)
	if err != nil {
		return nil, time.Time{}, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), notAfter, nil
}

func randSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		panic(err)
	}
	return n
}

func mustPKCS8(k crypto.PrivateKey) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		panic(err)
	}
	return der
}

func readPrivateKey(path string) (crypto.Signer, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s holds no PKCS#8 private key", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: unsupported key", path)
	}
	return s, nil
}

func writePEM(path, typ string, der []byte) error {
	return writeFile0600(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

// writeFile0600 writes atomically with owner-only permissions.
func writeFile0600(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

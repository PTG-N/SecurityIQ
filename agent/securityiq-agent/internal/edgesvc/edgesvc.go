// Package edgesvc holds what the zero-trust access services
// (cmd/accessbroker, cmd/accessconnector; decision 17 item 6,
// docs/agent/ZTA-BROKER.md) share: opening the enrolled identity, the
// self-signed TLS server certificate, the device CA from the enrolment
// chain, JSON logging and the event uploader. Standard library only.
package edgesvc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/accesspolicy"
	"github.com/securityiq/agent/internal/agent"
	"github.com/securityiq/agent/internal/controlplane"
	"github.com/securityiq/agent/internal/events"
)

// Open loads (or prepares) the enrolled identity in stateDir. token is the
// single-use enrolment token ("" once enrolled).
func Open(server, caPath, stateDir, token string, logger *log.Logger) (*agent.Agent, error) {
	if server == "" || stateDir == "" {
		return nil, errors.New("-server and -state are required")
	}
	roots, err := controlplane.LoadCA(caPath)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	return agent.New(agent.Config{ServerURL: server, StateDir: stateDir, RootCAs: roots, EnrolmentToken: token, Logger: logger})
}

// Logger is a JSON slog logger on w, plus a *log.Logger for code that
// wants one (the enrolment client).
func Logger(w io.Writer, service string) (*slog.Logger, *log.Logger) {
	l := slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo})).With("service", service)
	return l, slog.NewLogLogger(l.Handler(), slog.LevelInfo)
}

// SplitNames parses a comma-separated list of DNS names and IP addresses.
func SplitNames(s string) ([]string, error) {
	var out []string
	for _, n := range strings.Split(s, ",") {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" {
			continue
		}
		if net.ParseIP(n) == nil && !accesspolicy.ValidHostName(n) {
			return nil, fmt.Errorf("%q is not a DNS name or IP address", n)
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, errors.New("no names given")
	}
	return out, nil
}

// CertPaths are the TLS key and certificate files in a state directory.
func CertPaths(dir string) (cert, key string) {
	return filepath.Join(dir, "server-tls.pem"), filepath.Join(dir, "server-tls-key.pem")
}

// EnsureServerCert creates an ECDSA P-256 key and a self-signed
// certificate for names, once (devices and connectors trust exactly this
// certificate, from signed policy). An existing certificate is kept.
func EnsureServerCert(dir, org string, names []string) ([]byte, error) {
	cp, kp := CertPaths(dir)
	if raw, err := os.ReadFile(cp); err == nil {
		if _, kerr := os.Stat(kp); kerr == nil {
			return raw, nil
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: names[0], Organization: []string{org}},
		NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: time.Now().AddDate(2, 0, 0),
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
		return nil, err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(cp, certPEM, 0o644); err != nil {
		return nil, err
	}
	return certPEM, nil
}

// DeviceCAPool is the tenant device CA from an enrolment chain (leaf, then
// the CA that issued it).
func DeviceCAPool(chain []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	n, first := 0, true
	for rest := chain; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if first {
			first = false
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		pool.AddCert(c)
		n++
	}
	if n == 0 {
		return nil, errors.New("the enrolment certificate chain holds no device CA")
	}
	return pool, nil
}

// Uploader ships a service's own events in batches through the enrolled
// identity's POST events.
type Uploader struct {
	a   *agent.Agent
	log *slog.Logger
	ch  chan events.Event
}

// NewUploader makes an uploader with a bounded queue (10,000).
func NewUploader(a *agent.Agent, l *slog.Logger) *Uploader {
	return &Uploader{a: a, log: l, ch: make(chan events.Event, 10000)}
}

// Add queues an event; a full queue drops it.
func (u *Uploader) Add(e events.Event) {
	select {
	case u.ch <- e:
	default:
	}
}

// Run uploads every 3 s or 500 events until ctx ends.
func (u *Uploader) Run(ctx context.Context) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	var pending []events.Event
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-u.ch:
			pending = append(pending, e)
			if len(pending) < 500 {
				continue
			}
		case <-t.C:
		}
		if len(pending) == 0 {
			continue
		}
		if _, err := u.a.UploadEvents(ctx, pending); err != nil {
			u.log.Warn("event upload failed", "error", err.Error(), "kept", len(pending))
			if len(pending) > 5000 {
				pending = pending[len(pending)-5000:]
			}
			continue
		}
		pending = nil
	}
}

// Backoff returns the wait after failures consecutive failures (every, up
// to a minute).
func Backoff(every time.Duration, failures int) time.Duration {
	return min(every*time.Duration(1+failures/3), time.Minute)
}

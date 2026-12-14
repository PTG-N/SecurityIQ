package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/accesstest"
	"github.com/securityiq/agent/internal/module"
)

// gatewayListener accepts TLS 1.3 with the given certificate and protocols,
// requires a client certificate and records the peer CN.
func gatewayListener(t *testing.T, gw *accesstest.Gateway, protos []string) (string, chan string) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{gw.TLSCert},
		ClientAuth: tls.RequireAnyClientCert, NextProtos: protos,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	cns := make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tc := c.(*tls.Conn)
				if tc.Handshake() == nil && len(tc.ConnectionState().PeerCertificates) > 0 {
					cns <- tc.ConnectionState().PeerCertificates[0].Subject.CommonName
				}
				buf := make([]byte, 1)
				_, _ = c.Read(buf)
			}(c)
		}
	}()
	return ln.Addr().String(), cns
}

func TestDialGatewayPinsTheGatewayCertificate(t *testing.T) {
	ca := accesstest.NewCA()
	dev := ca.Device("DEV-0123456789ABCDEF")
	gw := accesstest.NewGateway("gw.test", "127.0.0.1")
	addr, cns := gatewayListener(t, gw, []string{"h2"})
	target := module.GatewayTarget{Address: addr, ServerName: "gw.test", CertificatePEM: gw.PEM}

	cfg, err := GatewayTLSConfig(target, dev.ChainPEM, dev.Key)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.InsecureSkipVerify || cfg.MinVersion != tls.VersionTLS13 {
		t.Fatal("gateway TLS must verify and be TLS 1.3")
	}
	c, err := DialGatewayTLS(context.Background(), target, cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if cn := <-cns; cn != dev.ID {
		t.Fatalf("gateway saw client CN %q", cn)
	}

	// Another certificate for the same name is refused: the pin is the cert.
	other := accesstest.NewGateway("gw.test", "127.0.0.1")
	bad := target
	bad.CertificatePEM = other.PEM
	cfg2, _ := GatewayTLSConfig(bad, dev.ChainPEM, dev.Key)
	if _, err := DialGatewayTLS(context.Background(), bad, cfg2); err == nil {
		t.Fatal("dialled a gateway whose certificate is not the pinned one")
	}
	// The server name must match the pinned certificate.
	wrongName := target
	wrongName.ServerName = "other.test"
	cfg3, _ := GatewayTLSConfig(wrongName, dev.ChainPEM, dev.Key)
	if _, err := DialGatewayTLS(context.Background(), wrongName, cfg3); err == nil {
		t.Fatal("dialled with a server name the certificate does not hold")
	}
}

func TestDialGatewayRefusals(t *testing.T) {
	ca := accesstest.NewCA()
	dev := ca.Device("DEV-0123456789ABCDEF")
	gw := accesstest.NewGateway("gw.test")
	target := module.GatewayTarget{Address: "127.0.0.1:1", ServerName: "gw.test", CertificatePEM: gw.PEM}

	if _, err := GatewayTLSConfig(module.GatewayTarget{Address: "x:1", ServerName: "gw.test"}, dev.ChainPEM, dev.Key); err == nil ||
		!strings.Contains(err.Error(), "pin") {
		t.Fatalf("no pinned certificate: %v", err)
	}
	if _, err := GatewayTLSConfig(target, nil, dev.Key); !errors.Is(err, module.ErrNoGatewayDialer) {
		t.Fatalf("not enrolled: %v", err)
	}
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := GatewayTLSConfig(target, dev.ChainPEM, otherKey); err == nil {
		t.Fatal("accepted a certificate that does not match the device key")
	}

	// A gateway that does not speak h2 is refused after the handshake.
	gw2 := accesstest.NewGateway("gw.test", "127.0.0.1")
	addr, _ := gatewayListener(t, gw2, []string{"http/1.1"})
	t2 := module.GatewayTarget{Address: addr, ServerName: "gw.test", CertificatePEM: gw2.PEM}
	cfg, _ := GatewayTLSConfig(t2, dev.ChainPEM, dev.Key)
	if _, err := DialGatewayTLS(context.Background(), t2, cfg); err == nil {
		t.Fatal("accepted a gateway without h2")
	}
}

func TestAgentDialGatewayFailsClosedBeforeEnrolment(t *testing.T) {
	a := &Agent{}
	if _, err := a.dialGateway(context.Background(), module.GatewayTarget{}); !errors.Is(err, module.ErrNoGatewayDialer) {
		t.Fatalf("before enrolment: %v", err)
	}
}

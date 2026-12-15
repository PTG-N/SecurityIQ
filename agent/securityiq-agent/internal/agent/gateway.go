package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/securityiq/agent/internal/module"
)

// gatewayDialTimeout bounds the TCP connect and the TLS handshake.
const gatewayDialTimeout = 15 * time.Second

// GatewayTLSConfig is the client configuration for one access gateway
// (module.GatewayDialer, decision 14): TLS 1.3 only, ALPN h2, the given
// certificate as the only root and the given server name. No system roots,
// no InsecureSkipVerify. clientChain and key are the device's enrolment
// certificate chain (PEM) and key; empty chain refuses.
func GatewayTLSConfig(t module.GatewayTarget, clientChain []byte, key ed25519.PrivateKey) (*tls.Config, error) {
	if t.Address == "" || t.ServerName == "" {
		return nil, errors.New("gateway address and server name are required")
	}
	roots := x509.NewCertPool()
	n := 0
	for rest := t.CertificatePEM; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("gateway certificate: %w", err)
		}
		roots.AddCert(c)
		n++
	}
	if n == 0 {
		return nil, errors.New("gateway certificate: no certificate in the policy (refusing to dial without a pin)")
	}
	var chain [][]byte
	for rest := clientChain; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			chain = append(chain, blk.Bytes)
		}
	}
	if len(chain) == 0 || key == nil {
		return nil, module.ErrNoGatewayDialer
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, fmt.Errorf("client certificate: %w", err)
	}
	if pub, ok := leaf.PublicKey.(ed25519.PublicKey); !ok || !pub.Equal(key.Public()) {
		return nil, errors.New("client certificate does not match the device key")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      roots,
		ServerName:   t.ServerName,
		NextProtos:   []string{"h2"},
		Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: key, Leaf: leaf}},
	}, nil
}

// DialGatewayTLS dials t with cfg and checks that h2 was negotiated.
func DialGatewayTLS(ctx context.Context, t module.GatewayTarget, cfg *tls.Config) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, gatewayDialTimeout)
	defer cancel()
	d := &tls.Dialer{NetDialer: &net.Dialer{KeepAlive: 30 * time.Second}, Config: cfg}
	c, err := d.DialContext(ctx, "tcp", t.Address)
	if err != nil {
		return nil, err
	}
	tc := c.(*tls.Conn)
	if tc.ConnectionState().NegotiatedProtocol != "h2" {
		tc.Close()
		return nil, errors.New("gateway did not negotiate h2")
	}
	return tc, nil
}

// dialGateway backs agentrt.Host.Gateways with the current enrolment
// certificate (renewals are picked up on the next dial).
func (a *Agent) dialGateway(ctx context.Context, t module.GatewayTarget) (*tls.Conn, error) {
	a.credMu.RLock()
	var chain []byte
	if a.creds != nil {
		chain = []byte(a.creds.ClientCertificate)
	}
	a.credMu.RUnlock()
	if len(chain) == 0 {
		return nil, module.ErrNoGatewayDialer
	}
	cfg, err := GatewayTLSConfig(t, chain, a.id.SigningKey())
	if err != nil {
		return nil, err
	}
	return DialGatewayTLS(ctx, t, cfg)
}

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"strings"
	"time"
)

const (
	agentPrefix = "/api/v1/agent-control/"
	adminPrefix = "/api/v1/agent-control/admin/"
	// enrolPath is the only agent route a device calls before it has a
	// certificate (DEPLOY-SERVER.md section 5).
	enrolPath = "/api/v1/agent-control/enrol"
	// maxBody: event batches <= 5 MiB, upload chunks 4 MiB (section 5.6).
	maxBody = 6 << 20
	// certHeader is the only header the API trusts from this proxy.
	certHeader = "X-Client-Cert-Sha256"
)

// proxyHandler applies the DEPLOY-SERVER.md section 5 rules in front of
// the API. upstream is the API's plain-HTTP base URL.
func proxyHandler(upstream *url.URL, logf func(string, ...interface{})) http.Handler {
	rp := &httputil.ReverseProxy{
		// Rewrite (not Director): the outgoing request starts without any
		// Forwarded / X-Forwarded-* header the client sent.
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstream)
			pr.Out.Host = upstream.Host
			stripClientCertHeaders(pr.Out.Header)
			if fp := verifiedFingerprint(pr.In.TLS); fp != "" {
				pr.Out.Header.Set(certHeader, fp)
			}
			if host, _, err := net.SplitHostPort(pr.In.RemoteAddr); err == nil {
				pr.Out.Header.Set("X-Forwarded-For", host) // replace, never append
			}
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
		},
		// Stream: long-poll answers and artefact downloads are not buffered.
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logf("upstream error %s %s: %v", r.Method, r.URL.Path, err)
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reason := refusePath(r); reason != "" {
			logf("refused %s %s from %s: %s", r.Method, r.URL.EscapedPath(), r.RemoteAddr, reason)
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if r.ContentLength > maxBody {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		}
		rp.ServeHTTP(w, r)
	})
}

// refusePath returns why a request may not be forwarded, or "".
// Only /api/v1/agent-control/... outside admin/, in canonical form: no
// percent-encoding (agent paths never need it), no "." or ".." segments
// and no empty segments, so the prefix check cannot be bypassed.
func refusePath(r *http.Request) string {
	p := r.URL.Path
	rawPath := r.RequestURI
	if i := strings.IndexByte(rawPath, '?'); i >= 0 {
		rawPath = rawPath[:i]
	}
	if r.URL.RawPath != "" || strings.ContainsRune(rawPath, '%') {
		return "encoded path"
	}
	if strings.ContainsRune(p, '\\') || path.Clean(p) != p {
		return "non-canonical path"
	}
	if !strings.HasPrefix(p, agentPrefix) {
		return "not an agent path"
	}
	if strings.HasPrefix(p+"/", adminPrefix) {
		return "admin API is not served on the agent port"
	}
	return ""
}

// stripClientCertHeaders removes every client-supplied X-Client-Cert-*
// header, whatever its case or spelling.
func stripClientCertHeaders(h http.Header) {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-client-cert") {
			delete(h, k)
		}
	}
}

// verifiedFingerprint is the lowercase hex SHA-256 of the client's leaf
// certificate DER, only when Go's TLS stack verified it against the device
// CA (VerifiedChains is set only then). "" otherwise.
func verifiedFingerprint(cs *tls.ConnectionState) string {
	if cs == nil || len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
		return ""
	}
	sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
	return hex.EncodeToString(sum[:])
}

// serverTLSConfig: TLS 1.2+, HTTP/1.1 only, client certificate optional
// but verified against clientCAs when presented.
func serverTLSConfig(cert tls.Certificate, clientCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.VerifyClientCertIfGiven,
		NextProtos:   []string{"http/1.1"},
	}
}

func loadCertPool(file string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	n := 0
	for {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		if !c.IsCA {
			return nil, fmt.Errorf("%s: certificate %q is not a CA", file, c.Subject.CommonName)
		}
		pool.AddCert(c)
		n++
	}
	if n == 0 {
		return nil, fmt.Errorf("%s holds no CA certificate", file)
	}
	return pool, nil
}

func newServer(listen string, upstream *url.URL, cert tls.Certificate, clientCAs *x509.CertPool, logf func(string, ...interface{})) *http.Server {
	return &http.Server{
		Addr:              listen,
		Handler:           proxyHandler(upstream, logf),
		TLSConfig:         serverTLSConfig(cert, clientCAs),
		ReadHeaderTimeout: 15 * time.Second,
		// The session long poll holds 25 s; section 5.6 asks for >= 60 s.
		ReadTimeout:  75 * time.Second,
		WriteTimeout: 120 * time.Second,
		IdleTimeout:  120 * time.Second,
		ErrorLog:     log.New(io.Discard, "", 0),
	}
}

func cmdServe(ctx context.Context, args []string, out io.Writer) error {
	fs := newFlags("serve")
	listen := fs.String("listen", ":8443", "listen address")
	up := fs.String("upstream", "http://security-api:8000", "API base URL (plain HTTP)")
	certFile := fs.String("cert", "", "server certificate PEM")
	keyFile := fs.String("key", "", "server key PEM")
	caFile := fs.String("client-ca", "", "device CA certificate(s) PEM")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *certFile == "" || *keyFile == "" || *caFile == "" {
		return errors.New("serve needs -cert, -key and -client-ca (fail closed)")
	}
	u, err := url.Parse(*up)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("bad -upstream %q", *up)
	}
	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		return fmt.Errorf("server certificate: %w", err)
	}
	pool, err := loadCertPool(*caFile)
	if err != nil {
		return fmt.Errorf("device CA: %w", err)
	}
	logger := log.New(out, "agentproxy ", log.LstdFlags|log.LUTC)
	srv := newServer(*listen, u, cert, pool, logger.Printf)
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	logger.Printf("listening on %s (TLS, client certificate optional and verified), forwarding %s to %s", ln.Addr(), agentPrefix, u)
	errc := make(chan error, 1)
	go func() { errc <- srv.ServeTLS(ln, "", "") }()
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// cmdHealthcheck completes a TLS handshake with the proxy (for the
// container health check: the image has no shell or curl).
func cmdHealthcheck(args []string, out io.Writer) error {
	fs := newFlags("healthcheck")
	addr := fs.String("addr", "127.0.0.1:8443", "proxy address")
	caFile := fs.String("ca", "", "CA that issued the server certificate")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *caFile == "" {
		return errors.New("healthcheck needs -ca (the server certificate is always verified)")
	}
	pool, err := loadCertPool(*caFile)
	if err != nil {
		return err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "localhost", RootCAs: pool}
	d := &net.Dialer{Timeout: 3 * time.Second}
	c, err := tls.DialWithDialer(d, "tcp", *addr, cfg)
	if err != nil {
		return err
	}
	_ = c.Close()
	fmt.Fprintln(out, "ok")
	return nil
}

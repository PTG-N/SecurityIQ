package experience

import (
	"bufio"
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// tlsTarget is an httptest TLS server; its certificate is the only root a
// test prober trusts.
func tlsTarget(t *testing.T, h http.HandlerFunc) (*httptest.Server, *prober) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, &prober{roots: pool}
}

func mustTarget(t *testing.T, tg Target) target {
	t.Helper()
	v, err := parseTarget(tg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func probeSettings() settings {
	s := defaults()
	s.probeTimeout = 5 * time.Second
	return s
}

func TestProbeOK(t *testing.T) {
	var ua, cookie string
	var method string
	srv, p := tlsTarget(t, func(w http.ResponseWriter, r *http.Request) {
		ua, cookie, method = r.UserAgent(), r.Header.Get("Cookie"), r.Method
		_, _ = io.WriteString(w, strings.Repeat("x", 200000))
	})
	tg := mustTarget(t, Target{ID: "intranet", URL: srv.URL + "/health?token=secret"})
	r := p.probe(context.Background(), tg, probeSettings())
	if !r.OK || r.Status != 200 || r.Error != "" {
		t.Fatalf("result %+v", r)
	}
	// Windows' monotonic clock advances per timer tick, so loopback
	// timings there can be 0.
	positive := func(v float64) bool { return v > 0 || (runtime.GOOS == "windows" && v == 0) }
	if !positive(r.ConnectMs) || !positive(r.TLSMs) || !positive(r.TTFBMs) || r.TotalMs < r.TTFBMs {
		t.Fatalf("timings %+v", r)
	}
	if r.Bytes != defaultMaxBody {
		t.Fatalf("read %d bytes, want the cap %d", r.Bytes, defaultMaxBody)
	}
	if ua != UserAgent || cookie != "" || method != "GET" {
		t.Fatalf("request UA %q cookie %q method %q", ua, cookie, method)
	}
	if r.Host != "127.0.0.1" || r.Via != viaDirect {
		t.Fatalf("host/via %+v", r)
	}
	// Only the target id and host are reported: never the path or query.
	raw := r.raw()
	for _, v := range raw {
		if s, ok := v.(string); ok && (strings.Contains(s, "token") || strings.Contains(s, "/health")) {
			t.Fatalf("raw carries the URL: %v", raw)
		}
	}
}

func TestProbeHeadAndExpectedStatus(t *testing.T) {
	srv, p := tlsTarget(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "HEAD" {
			t.Errorf("method %s", r.Method)
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	tg := mustTarget(t, Target{ID: "sso", URL: srv.URL, Method: "HEAD", ExpectStatus: []int{401}})
	if r := p.probe(context.Background(), tg, probeSettings()); !r.OK || r.Status != 401 || r.Bytes != 0 {
		t.Fatalf("result %+v", r)
	}
	tg = mustTarget(t, Target{ID: "sso", URL: srv.URL, Method: "HEAD"})
	if r := p.probe(context.Background(), tg, probeSettings()); r.OK || r.Error != errStatus {
		t.Fatalf("401 without expect_status: %+v", r)
	}
}

func TestProbeServerError(t *testing.T) {
	srv, p := tlsTarget(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })
	r := p.probe(context.Background(), mustTarget(t, Target{ID: "a", URL: srv.URL}), probeSettings())
	if r.OK || r.Status != 503 || r.Error != errStatus {
		t.Fatalf("result %+v", r)
	}
}

func TestProbeCertificateAlwaysVerified(t *testing.T) {
	srv, _ := tlsTarget(t, func(w http.ResponseWriter, r *http.Request) {})
	p := &prober{roots: x509.NewCertPool()} // does not trust the test server
	r := p.probe(context.Background(), mustTarget(t, Target{ID: "a", URL: srv.URL}), probeSettings())
	if r.OK || r.Error != errTLS || r.Status != 0 {
		t.Fatalf("untrusted certificate: %+v", r)
	}
	// A name the certificate does not hold fails too (example.com resolves
	// to the test server only through the dialer).
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	srv2, p2 := tlsTarget(t, func(w http.ResponseWriter, r *http.Request) {})
	_ = srv2
	p2.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(srv2.URL, "https://"))
	}
	r = p2.probe(context.Background(), mustTarget(t, Target{ID: "a", URL: "https://wrong-name.example:" + port}), probeSettings())
	if r.OK || r.Error != errTLS {
		t.Fatalf("wrong host name: %+v", r)
	}
}

func TestProbeRedirects(t *testing.T) {
	var srv *httptest.Server
	srv, p := tlsTarget(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			_, _ = io.WriteString(w, "ok")
		case "/elsewhere":
			u, _ := url.Parse(srv.URL)
			http.Redirect(w, r, "https://localhost:"+u.Port()+"/final", http.StatusFound)
		case "/downgrade":
			http.Redirect(w, r, "http://"+r.Host+"/final", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		}
	})
	_ = srv
	if r := p.probe(context.Background(), mustTarget(t, Target{ID: "a", URL: srv.URL + "/same"}), probeSettings()); !r.OK || r.Status != 200 {
		t.Fatalf("same-host redirect: %+v", r)
	}
	for _, path := range []string{"/elsewhere", "/downgrade", "/loop"} {
		r := p.probe(context.Background(), mustTarget(t, Target{ID: "a", URL: srv.URL + path}), probeSettings())
		if r.OK || r.Error != errOffHost || r.Status != http.StatusFound {
			t.Fatalf("%s: %+v", path, r)
		}
	}
}

func TestProbeSlowAndTimeout(t *testing.T) {
	srv, p := tlsTarget(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(120 * time.Millisecond)
		_, _ = io.WriteString(w, "late")
	})
	r := p.probe(context.Background(), mustTarget(t, Target{ID: "a", URL: srv.URL, SlowMs: 50}), probeSettings())
	if !r.OK || !r.Slow || r.TTFBMs < 100 {
		t.Fatalf("slow: %+v", r)
	}
	s := probeSettings()
	s.probeTimeout = 60 * time.Millisecond
	r = p.probe(context.Background(), mustTarget(t, Target{ID: "a", URL: srv.URL}), s)
	if r.OK || r.Error != errTimeout {
		t.Fatalf("timeout: %+v", r)
	}
}

func TestProbeConnectRefused(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	p := &prober{roots: x509.NewCertPool()}
	r := p.probe(context.Background(), mustTarget(t, Target{ID: "a", URL: "https://" + addr}), probeSettings())
	if r.OK || r.Error != errConnect {
		t.Fatalf("result %+v", r)
	}
}

// connectProxy is a minimal HTTP CONNECT proxy standing in for the access
// module's loopback proxy. refuse makes it answer 403.
func connectProxy(t *testing.T, refuse bool) (string, *int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var hits int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				atomic.AddInt32(&hits, 1)
				if refuse {
					_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
					return
				}
				up, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	return ln.Addr().String(), &hits
}

func TestProbeViaAccessProxy(t *testing.T) {
	srv, p := tlsTarget(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	proxy, hits := connectProxy(t, false)
	s := probeSettings()
	s.accessProxy = proxy
	r := p.probe(context.Background(), mustTarget(t, Target{ID: "erp", URL: srv.URL, ViaAccess: true}), s)
	if !r.OK || r.Via != viaAccessGW || atomic.LoadInt32(hits) != 1 || r.TLSMs < 0 {
		t.Fatalf("via access: %+v hits %d", r, atomic.LoadInt32(hits))
	}
	// A direct target never touches the proxy, whatever the environment says.
	t.Setenv("HTTPS_PROXY", "http://"+proxy)
	if r := p.probe(context.Background(), mustTarget(t, Target{ID: "d", URL: srv.URL}), s); !r.OK || atomic.LoadInt32(hits) != 1 {
		t.Fatalf("direct probe used a proxy: %+v hits %d", r, atomic.LoadInt32(hits))
	}
	// The access module refusing (not an app, isolated) is a proxy error.
	refusing, _ := connectProxy(t, true)
	s.accessProxy = refusing
	if r := p.probe(context.Background(), mustTarget(t, Target{ID: "erp", URL: srv.URL, ViaAccess: true}), s); r.OK || r.Error != errProxy {
		t.Fatalf("refusing proxy: %+v", r)
	}
	// No access module listening.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	s.accessProxy = ln.Addr().String()
	ln.Close()
	if r := p.probe(context.Background(), mustTarget(t, Target{ID: "erp", URL: srv.URL, ViaAccess: true}), s); r.OK || r.Error != errProxy {
		t.Fatalf("no proxy: %+v", r)
	}
}

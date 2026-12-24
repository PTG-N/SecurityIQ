package experience

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"time"
)

// UserAgent is the only request header a probe sets.
const UserAgent = "SecurityIQ-Experience/1"

const maxRedirects = 3

// probeResult is one target's outcome (EXPERIENCE.md section 1.5).
type probeResult struct {
	TargetID  string
	Host      string
	Via       string // direct | access_gateway
	OK        bool
	Status    int
	DNSMs     float64
	ConnectMs float64
	TLSMs     float64
	TTFBMs    float64
	TotalMs   float64
	Slow      bool
	Bytes     int64
	Error     string // "" or one of the categories below
}

// Error categories (closed set; never the error text, which could echo a
// URL or a server message).
const (
	errDNS       = "dns"
	errConnect   = "connect"
	errTLS       = "tls"
	errTimeout   = "timeout"
	errProxy     = "proxy"
	errOffHost   = "redirect_off_host"
	errStatus    = "status"
	errBudget    = "budget"
	errOther     = "other"
	viaDirect    = "direct"
	viaAccessGW  = "access_gateway"
	defaultPort  = "443"
	maxHeaderLen = 64 << 10
)

func (r probeResult) raw() map[string]interface{} {
	m := map[string]interface{}{
		"target_id": r.TargetID, "host": r.Host, "via": r.Via, "ok": r.OK, "status": r.Status,
		"total_ms": round1(r.TotalMs), "slow": r.Slow, "bytes": r.Bytes,
	}
	for k, v := range map[string]float64{"dns_ms": r.DNSMs, "connect_ms": r.ConnectMs, "tls_ms": r.TLSMs, "ttfb_ms": r.TTFBMs} {
		if v > 0 {
			m[k] = round1(v)
		}
	}
	if r.Error != "" {
		m["error"] = r.Error
	}
	return m
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func hostPort(u *url.URL) (string, string) {
	p := u.Port()
	if p == "" {
		p = defaultPort
	}
	return strings.ToLower(u.Hostname()), p
}

// rootPool is the system roots plus the policy's extra CAs. Verification
// is never turned off: when the system pool cannot be loaded, only the
// policy's CAs are trusted (fail closed, not open).
func rootPool(extra []*x509.Certificate) *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	for _, c := range extra {
		pool.AddCert(c)
	}
	return pool
}

// prober runs probes. Roots and Dial are overridable in tests only.
type prober struct {
	roots *x509.CertPool
	// dial overrides the TCP dialer (tests); nil uses net.Dialer.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// probe makes exactly one bounded request to t (EXPERIENCE.md section 2).
func (p *prober) probe(ctx context.Context, t target, s settings) probeResult {
	host, port := hostPort(t.URL)
	res := probeResult{TargetID: t.ID, Host: host, Via: viaDirect}
	ctx, cancel := context.WithTimeout(ctx, s.probeTimeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: s.probeTimeout, KeepAlive: -1}
	tr := &http.Transport{
		// Never the environment's proxy settings.
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		TLSClientConfig:        &tls.Config{RootCAs: p.roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    s.probeTimeout,
		ResponseHeaderTimeout:  s.probeTimeout,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxIdleConns:           -1,
		MaxResponseHeaderBytes: maxHeaderLen,
		ForceAttemptHTTP2:      true,
	}
	if p.dial != nil {
		tr.DialContext = p.dial
	}
	if t.ViaAccess {
		res.Via = viaAccessGW
		tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: s.accessProxy})
	}
	defer tr.CloseIdleConnections()

	offHost := false
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			h, pt := hostPort(req.URL)
			if req.URL.Scheme != "https" || h != host || pt != port || len(via) > maxRedirects {
				offHost = true
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	// The trace callbacks can run on the transport's dial goroutines (a
	// losing parallel dial may finish after Do returns), so they write only
	// these locals under tmu; res takes a snapshot after Do.
	var (
		tmu                                  sync.Mutex
		start, dnsStart, connStart, tlsStart time.Time
		dnsMs, connectMs, tlsMs, ttfbMs      float64
	)
	snapshot := func() {
		tmu.Lock()
		res.DNSMs, res.ConnectMs, res.TLSMs, res.TTFBMs = dnsMs, connectMs, tlsMs, ttfbMs
		tmu.Unlock()
	}
	trace := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { tmu.Lock(); dnsStart = time.Now(); tmu.Unlock() },
		DNSDone: func(httptrace.DNSDoneInfo) {
			tmu.Lock()
			if !dnsStart.IsZero() {
				dnsMs += ms(time.Since(dnsStart))
			}
			tmu.Unlock()
		},
		ConnectStart: func(string, string) { tmu.Lock(); connStart = time.Now(); tmu.Unlock() },
		ConnectDone: func(_, _ string, err error) {
			tmu.Lock()
			if err == nil && !connStart.IsZero() {
				connectMs += ms(time.Since(connStart))
			}
			tmu.Unlock()
		},
		TLSHandshakeStart: func() { tmu.Lock(); tlsStart = time.Now(); tmu.Unlock() },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			tmu.Lock()
			if err == nil && !tlsStart.IsZero() {
				tlsMs += ms(time.Since(tlsStart))
			}
			tmu.Unlock()
		},
		GotFirstResponseByte: func() {
			tmu.Lock()
			if ttfbMs == 0 {
				ttfbMs = ms(time.Since(start))
			}
			tmu.Unlock()
		},
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), t.Method, t.URL.String(), nil)
	if err != nil {
		res.Error = errOther
		return res
	}
	req.Header.Set("User-Agent", UserAgent)
	tmu.Lock()
	start = time.Now()
	t0 := start
	tmu.Unlock()
	resp, err := client.Do(req)
	snapshot()
	if err != nil {
		res.TotalMs = ms(time.Since(t0))
		res.Error = classify(ctx, err, t.ViaAccess)
		return res
	}
	res.Status = resp.StatusCode
	if t.Method != "HEAD" && t.MaxBody > 0 {
		n, _ := io.CopyN(io.Discard, resp.Body, t.MaxBody)
		res.Bytes = n
	}
	resp.Body.Close()
	res.TotalMs = ms(time.Since(t0))
	res.Slow = res.TTFBMs > float64(t.SlowMs)
	switch {
	case offHost:
		res.Error = errOffHost
	case !t.expected(resp.StatusCode):
		res.Error = errStatus
	default:
		res.OK = true
	}
	return res
}

// classify maps a transport error onto the closed set of categories.
func classify(ctx context.Context, err error, viaProxy bool) string {
	var dnsErr *net.DNSError
	var certInvalid x509.CertificateInvalidError
	var unknownAuth x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var recHdr tls.RecordHeaderError
	var verify *tls.CertificateVerificationError
	var opErr *net.OpError
	msg := err.Error()
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return errTimeout
	case viaProxy && (strings.Contains(msg, "proxyconnect") || isProxyRefusal(msg)):
		return errProxy
	case errors.As(err, &dnsErr):
		return errDNS
	case errors.As(err, &certInvalid), errors.As(err, &unknownAuth), errors.As(err, &hostname),
		errors.As(err, &recHdr), errors.As(err, &verify), strings.Contains(msg, "tls:"):
		return errTLS
	case errors.As(err, &opErr):
		if opErr.Timeout() {
			return errTimeout
		}
		return errConnect
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return errTimeout
	}
	return errOther
}

// isProxyRefusal: Go reports a non-200 answer to CONNECT as an error with
// the proxy's status text and no wrapped type.
func isProxyRefusal(msg string) bool {
	for _, s := range []string{"Forbidden", "Bad Gateway", "Service Unavailable", "Proxy Authentication Required", "Not Found", "Gateway Timeout"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

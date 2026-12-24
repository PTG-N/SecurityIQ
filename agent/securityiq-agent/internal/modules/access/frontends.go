package access

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/accesspolicy"
)

// ── SOCKS5 (RFC 1928): CONNECT only, no authentication ─────────────────────

const (
	socksOK          = 0x00
	socksFailure     = 0x01
	socksNotAllowed  = 0x02
	socksHostUnreach = 0x04
	socksCmdUnsupp   = 0x07
	socksAddrUnsupp  = 0x08
)

func (m *Module) serveSOCKS(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go m.handleSOCKS(c)
	}
}

func socksReply(c net.Conn, code byte) {
	_, _ = c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
}

func (m *Module) handleSOCKS(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 5 {
		c.Close()
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		c.Close()
		return
	}
	noAuth := false
	for _, x := range methods {
		noAuth = noAuth || x == 0
	}
	if !noAuth {
		_, _ = c.Write([]byte{5, 0xFF})
		c.Close()
		return
	}
	_, _ = c.Write([]byte{5, 0})
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 5 {
		c.Close()
		return
	}
	if req[1] != 1 {
		socksReply(c, socksCmdUnsupp)
		c.Close()
		return
	}
	var host string
	switch req[3] {
	case 1, 4:
		n := 4
		if req[3] == 4 {
			n = 16
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(br, b); err != nil {
			c.Close()
			return
		}
		a, _ := netip.AddrFromSlice(b)
		host = a.Unmap().String()
	case 3:
		l, err := br.ReadByte()
		if err != nil {
			c.Close()
			return
		}
		b := make([]byte, l)
		if _, err := io.ReadFull(br, b); err != nil {
			c.Close()
			return
		}
		host = accesspolicy.NormaliseHost(string(b))
	default:
		socksReply(c, socksAddrUnsupp)
		c.Close()
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		c.Close()
		return
	}
	info := &connInfo{frontEnd: "socks", host: host, port: binary.BigEndian.Uint16(pb)}
	tc, err := m.dial(m.ctxOr(), info)
	if err != nil {
		code := byte(socksHostUnreach)
		var de *denyError
		if errors.As(err, &de) {
			code = socksNotAllowed
		}
		socksReply(c, code)
		c.Close()
		m.emit(info, 0, 0)
		return
	}
	socksReply(c, socksOK)
	_ = c.SetDeadline(time.Time{})
	m.splice(&bufferedConn{Conn: c, r: br}, tc, info)
}

// bufferedConn keeps bytes the handshake reader already buffered.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (m *Module) ctxOr() context.Context {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx != nil {
		return m.ctx
	}
	return context.Background()
}

// ── Per-app forwards ────────────────────────────────────────────────────────

func (m *Module) serveForward(l net.Listener, f Forward) {
	host, port, _ := accesspolicy.SplitTarget(f.Target)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			info := &connInfo{frontEnd: "forward", app: f.App, host: host, port: port}
			tc, err := m.dial(m.ctxOr(), info)
			if err != nil {
				c.Close()
				m.emit(info, 0, 0)
				return
			}
			m.splice(c, tc, info)
		}(c)
	}
}

// ── HTTP proxy: CONNECT, absolute-URI HTTP, and the PAC file ───────────────

func (m *Module) serveHTTP(l net.Listener) {
	srv := &http.Server{Handler: http.HandlerFunc(m.handleHTTP), ReadHeaderTimeout: 30 * time.Second}
	_ = srv.Serve(l)
}

func denyText(err error) (int, string, string) {
	var de *denyError
	if errors.As(err, &de) {
		if de.reason == accesspolicy.ReasonSignInRequired || de.reason == accesspolicy.ReasonMFARequired {
			return http.StatusForbidden, de.reason, fmt.Sprintf("SecurityIQ private access: denied (%s). Sign in with MFA: open /signin on this device's access proxy (default http://127.0.0.1:3128/signin)\n", de.reason)
		}
		return http.StatusForbidden, de.reason, fmt.Sprintf("SecurityIQ private access: denied (%s)\n", de.reason)
	}
	var dl *dialError
	if errors.As(err, &dl) {
		return http.StatusBadGateway, dl.reason, fmt.Sprintf("SecurityIQ private access: %s\n", dl.reason)
	}
	return http.StatusBadGateway, "error", "SecurityIQ private access: error\n"
}

func (m *Module) handleHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		m.handleConnect(w, r)
	case r.URL.IsAbs():
		m.handleForwardHTTP(w, r)
	case isSignInPath(r.URL.Path):
		m.handleSignIn(w, r)
	case r.Method == http.MethodGet && (r.URL.Path == "/proxy.pac" || r.URL.Path == "/wpad.dat"):
		m.mu.Lock()
		pac := buildPAC(m.cfg, m.httpAddr)
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, pac)
	default:
		http.Error(w, "SecurityIQ access proxy", http.StatusNotFound)
	}
}

func (m *Module) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := accesspolicy.SplitTarget(r.Host)
	if err != nil {
		http.Error(w, "bad CONNECT target", http.StatusBadRequest)
		return
	}
	info := &connInfo{frontEnd: "connect", host: host, port: port}
	tc, err := m.dial(r.Context(), info)
	if err != nil {
		code, reason, text := denyText(err)
		w.Header().Set(accesspolicy.HeaderDeny, reason)
		http.Error(w, text, code)
		m.emit(info, 0, 0)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		tc.Close()
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	c, brw, err := hj.Hijack()
	if err != nil {
		tc.Close()
		return
	}
	_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	m.splice(&bufferedConn{Conn: c, r: brw.Reader}, tc, info)
}

// hopHeaders are removed before a request is forwarded.
var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func (m *Module) handleForwardHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Scheme != "http" {
		http.Error(w, "only http:// is forwarded; use CONNECT for TLS", http.StatusBadRequest)
		return
	}
	hostport := r.URL.Host
	if _, _, err := net.SplitHostPort(hostport); err != nil {
		hostport = net.JoinHostPort(strings.Trim(hostport, "[]"), "80")
	}
	host, port, err := accesspolicy.SplitTarget(hostport)
	if err != nil {
		http.Error(w, "bad target", http.StatusBadRequest)
		return
	}
	info := &connInfo{frontEnd: "http", host: host, port: port}
	tc, err := m.dial(r.Context(), info)
	if err != nil {
		code, reason, text := denyText(err)
		w.Header().Set(accesspolicy.HeaderDeny, reason)
		http.Error(w, text, code)
		m.emit(info, 0, 0)
		return
	}
	defer func() {
		tc.Close()
		m.mu.Lock()
		delete(m.open, tc)
		m.mu.Unlock()
		m.emit(info, tc.up.Load(), tc.down.Load())
	}()
	out := r.Clone(r.Context())
	out.RequestURI = ""
	for _, h := range hopHeaders {
		out.Header.Del(h)
	}
	tr := &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return netConn{tunnelConn: tc, local: dummyAddr("access"), remote: dummyAddr(hostport)}, nil
		},
		DisableKeepAlives: true, DisableCompression: true, Proxy: nil,
	}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(out)
	if err != nil {
		http.Error(w, "SecurityIQ private access: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for _, h := range hopHeaders {
		resp.Header.Del(h)
	}
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

type dummyAddr string

func (a dummyAddr) Network() string { return "siq-tunnel" }
func (a dummyAddr) String() string  { return string(a) }

// ── PAC ─────────────────────────────────────────────────────────────────────

// buildPAC returns the proxy auto-config script: app hosts go to the
// access proxy, everything else to pac_default. CIDR apps match only IP
// literals (isInNet on a name would make the browser resolve it). IPv6
// CIDR apps are not expressible in every browser's PAC and are left out.
func buildPAC(c *compiled, proxyAddr string) string {
	var b strings.Builder
	b.WriteString("// SecurityIQ private access (generated by the agent; do not edit)\n")
	b.WriteString("function FindProxyForURL(url, host) {\n  host = host.toLowerCase();\n")
	b.WriteString("  var ip4 = /^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$/.test(host);\n")
	var conds []string
	if c.cfg.Enabled && proxyAddr != "" {
		for _, a := range c.apps {
			for _, p := range a.HostPatterns() {
				switch {
				case strings.HasPrefix(p, "*."):
					conds = append(conds, "dnsDomainIs(host, "+strconv.Quote(p[1:])+")")
				case strings.Contains(p, "/"):
					pre, err := netip.ParsePrefix(p)
					if err != nil {
						continue
					}
					if pre.IsSingleIP() {
						conds = append(conds, "host == "+strconv.Quote(pre.Addr().String()))
						continue
					}
					if !pre.Addr().Is4() {
						continue
					}
					mask := net.CIDRMask(pre.Bits(), 32)
					conds = append(conds, fmt.Sprintf("(ip4 && isInNet(host, %q, %q))", pre.Addr().String(), net.IP(mask).String()))
				default:
					conds = append(conds, "host == "+strconv.Quote(p))
				}
			}
		}
	}
	conds = uniq(conds)
	if len(conds) > 0 {
		b.WriteString("  if (" + strings.Join(conds, " ||\n      ") + ")\n")
		b.WriteString("    return " + strconv.Quote("PROXY "+proxyAddr) + ";\n")
	}
	b.WriteString("  return " + strconv.Quote(c.cfg.PACDefault) + ";\n}\n")
	return b.String()
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	out := in[:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

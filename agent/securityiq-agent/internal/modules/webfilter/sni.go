package webfilter

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/securityiq/agent/internal/accesspolicy"
)

// sniProxy is the optional SNI-checking HTTP proxy (ZTNA-SWG-DESIGN.md
// 5.3): CONNECT host:port is checked by name, then the TLS ClientHello is
// peeked and its SNI checked, then bytes are copied to a direct connection.
// TLS is never terminated. Plain http:// requests are checked by host and
// forwarded directly.
type sniProxy struct {
	m      *Module
	mu     sync.Mutex
	l      net.Listener
	listen string
	srv    *http.Server
	dialer net.Dialer
}

func newSNIProxy(m *Module) *sniProxy {
	return &sniProxy{m: m, dialer: net.Dialer{Timeout: 15 * time.Second}}
}

func (p *sniProxy) addr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.l == nil {
		return ""
	}
	return p.l.Addr().String()
}

func (p *sniProxy) ensure(listen string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.l != nil && p.listen == listen {
		return nil
	}
	if p.l != nil {
		p.l.Close()
		p.l = nil
	}
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	p.l, p.listen = l, listen
	p.srv = &http.Server{Handler: http.HandlerFunc(p.handle), ReadHeaderTimeout: 30 * time.Second}
	go func(srv *http.Server) { _ = srv.Serve(l) }(p.srv)
	return nil
}

func (p *sniProxy) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.l != nil {
		p.l.Close()
		p.l, p.listen = nil, ""
	}
}

// check returns the verdict for a host name (IP literals are not filtered
// here: DNS never saw them; the CONNECT host and SNI are what we have).
func (p *sniProxy) check(host string) verdict {
	h := accesspolicy.NormaliseHost(host)
	if !validDomain(h) {
		return verdict{}
	}
	eng := p.m.res.eng.Load()
	if eng == nil {
		return verdict{}
	}
	return eng.decide(h)
}

func (p *sniProxy) handle(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		p.handleConnect(w, r)
	case r.URL.IsAbs() && r.URL.Scheme == "http":
		p.handleHTTP(w, r)
	default:
		http.Error(w, "SecurityIQ web filter proxy", http.StatusBadRequest)
	}
}

func (p *sniProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "bad CONNECT target", http.StatusBadRequest)
		return
	}
	if v := p.check(host); v.block {
		p.m.emitBlock("connect", accesspolicy.NormaliseHost(host), v, map[string]interface{}{"port": port})
		http.Error(w, "Blocked by SecurityIQ web filter ("+v.reason+")", http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	c, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	// Peek the first TLS record for the SNI (10 s for the client to start).
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	first, sni := peekClientHello(brw.Reader)
	_ = c.SetReadDeadline(time.Time{})
	if sni != "" && !strings.EqualFold(sni, host) {
		if v := p.check(sni); v.block {
			p.m.emitBlock("sni", accesspolicy.NormaliseHost(sni), v, map[string]interface{}{"connect_host": host, "port": port})
			return
		}
	}
	up, err := p.dialer.DialContext(r.Context(), "tcp", r.Host)
	if err != nil {
		return
	}
	defer up.Close()
	if len(first) > 0 {
		if _, err := up.Write(first); err != nil {
			return
		}
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, brw.Reader)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		close(done)
	}()
	_, _ = io.Copy(c, up)
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func (p *sniProxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if v := p.check(r.URL.Hostname()); v.block {
		p.m.emitBlock("http", accesspolicy.NormaliseHost(r.URL.Hostname()), v, nil)
		http.Error(w, "Blocked by SecurityIQ web filter ("+v.reason+")", http.StatusForbidden)
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	for _, h := range hopHeaders {
		out.Header.Del(h)
	}
	tr := &http.Transport{Proxy: nil, DialContext: p.dialer.DialContext, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(out)
	if err != nil {
		http.Error(w, "upstream error", http.StatusBadGateway)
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

// peekClientHello reads one TLS record when the stream starts with a TLS
// handshake and returns the bytes read and the SNI host name ("" when
// absent or not TLS). The bytes must be forwarded first.
func peekClientHello(r *bufio.Reader) ([]byte, string) {
	hdr, err := r.Peek(5)
	if err != nil || hdr[0] != 0x16 || hdr[1] != 3 {
		return nil, ""
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	if n == 0 || n > 16384+256 {
		return nil, ""
	}
	rec := make([]byte, 5+n)
	if _, err := io.ReadFull(r, rec); err != nil {
		return rec, ""
	}
	sni, _ := parseSNI(rec[5:])
	return rec, sni
}

var errNoSNI = errors.New("no SNI")

// parseSNI extracts server_name from a ClientHello handshake message
// (RFC 8446 4.1.2, RFC 6066 3). Only the first record is read: a
// ClientHello split over records yields no SNI (then only the CONNECT host
// was checked).
func parseSNI(b []byte) (string, error) {
	if len(b) < 4 || b[0] != 1 {
		return "", errNoSNI
	}
	l := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	b = b[4:]
	if l < len(b) {
		b = b[:l]
	}
	// version(2) random(32)
	if len(b) < 34 {
		return "", errNoSNI
	}
	b = b[34:]
	skip := func(lenBytes int) bool {
		if len(b) < lenBytes {
			return false
		}
		n := 0
		for i := 0; i < lenBytes; i++ {
			n = n<<8 | int(b[i])
		}
		if len(b) < lenBytes+n {
			return false
		}
		b = b[lenBytes+n:]
		return true
	}
	if !skip(1) || !skip(2) || !skip(1) { // session id, cipher suites, compression
		return "", errNoSNI
	}
	if len(b) < 2 {
		return "", errNoSNI
	}
	ext := b[2:]
	if el := int(binary.BigEndian.Uint16(b)); el < len(ext) {
		ext = ext[:el]
	}
	for len(ext) >= 4 {
		typ := binary.BigEndian.Uint16(ext)
		n := int(binary.BigEndian.Uint16(ext[2:]))
		if len(ext) < 4+n {
			break
		}
		data := ext[4 : 4+n]
		ext = ext[4+n:]
		if typ != 0 || len(data) < 2 {
			continue
		}
		list := data[2:]
		for len(list) >= 3 {
			nt := list[0]
			nl := int(binary.BigEndian.Uint16(list[1:]))
			if len(list) < 3+nl {
				break
			}
			if nt == 0 {
				return strings.ToLower(string(list[3 : 3+nl])), nil
			}
			list = list[3+nl:]
		}
	}
	return "", errNoSNI
}

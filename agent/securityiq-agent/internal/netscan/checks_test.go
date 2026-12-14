package netscan

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var loopback = netip.MustParseAddr("127.0.0.1")

// testProber probes 127.0.0.1 only, fast, with an in-memory log.
func testProber(t *testing.T) *Prober {
	t.Helper()
	scope, err := NewScope([]string{"127.0.0.0/8"}, []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	if err != nil {
		t.Fatal(err)
	}
	log, _ := OpenProbeLog("")
	return &Prober{JobID: "nsj-test", Scope: scope, Limiter: NewLimiter(1000, 100), Log: log,
		NotAfter: time.Now().Add(time.Minute), DialTimeout: time.Second, IOTimeout: 3 * time.Second}
}

// serve runs handler for every connection on a loopback port.
func serve(t *testing.T, handler func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				handler(c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func findingIDs(fs []Finding) map[string]Finding {
	m := map[string]Finding{}
	for _, f := range fs {
		m[f.CheckID] = f
	}
	return m
}

func requireFindings(t *testing.T, fs []Finding, ids ...string) {
	t.Helper()
	got := findingIDs(fs)
	for _, id := range ids {
		if _, ok := got[id]; !ok {
			t.Errorf("missing finding %s; got %v", id, keys(got))
		}
	}
}

func keys(m map[string]Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// weakCert: RSA 1024, self-signed, expired, names only weak.test.
func weakCert(t *testing.T, expired bool) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := time.Now().Add(-24 * time.Hour)
	if !expired {
		notAfter = time.Now().Add(365 * 24 * time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "weak.test"}, DNSNames: []string{"weak.test"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

// weakTLSServer serves HTTPS with the weak certificate, TLS 1.0 and 3DES
// enabled, and no security headers.
func weakTLSServer(t *testing.T, expired bool) int {
	cert, _ := weakCert(t, expired)
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
		io.WriteString(w, "<html><head><title>Welcome to nginx!</title></head></html>")
	}), ErrorLog: log.New(io.Discard, "", 0)}
	go srv.Serve(tls.NewListener(ln, cfg))
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().(*net.TCPAddr).Port
}

func TestTLSChecksAgainstWeakServer(t *testing.T) {
	port := weakTLSServer(t, true)
	p := testProber(t)
	rep, ok := probeTLS(context.Background(), p, loopback, port, "")
	if !ok {
		t.Fatal("TLS not detected")
	}
	if !contains(rep.Versions, "TLS 1.0") || !contains(rep.Versions, "TLS 1.3") {
		t.Errorf("versions %v", rep.Versions)
	}
	if !contains(rep.WeakSuites, "3DES") || contains(rep.WeakSuites, "RC4") {
		t.Errorf("weak suites %v", rep.WeakSuites)
	}
	fs := tlsFindings("127.0.0.1", port, "https", "", rep, time.Now())
	requireFindings(t, fs, "tls.legacy_protocol", "tls.weak_cipher", "tls.cert_expired", "tls.self_signed", "tls.hostname_mismatch", "tls.weak_key")
}

func TestHTTPSChecksUsePinnedCertificate(t *testing.T) {
	port := weakTLSServer(t, false)
	p := testProber(t)
	rep, ok := probeTLS(context.Background(), p, loopback, port, "")
	if !ok || len(rep.Chain) == 0 {
		t.Fatal("no chain")
	}
	cfg := pinnedTLSConfig(rep.Chain[0], "")
	if cfg == nil || cfg.ServerName != "weak.test" {
		t.Fatalf("pinned config: %+v", cfg)
	}
	var pr PortResult
	fs := checkHTTP(context.Background(), p, HostAddr{Addr: loopback}, port, cfg, &pr)
	requireFindings(t, fs, "http.security_headers", "http.default_page")
	if !strings.Contains(findingIDs(fs)["http.security_headers"].Evidence, "Strict-Transport-Security") {
		t.Error("HSTS not reported missing over HTTPS")
	}
	if pr.Service != "https" || pr.CPE != "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*" {
		t.Errorf("fingerprint %+v", pr)
	}
	// A different certificate is not trusted by the pinned config.
	other, _ := weakCert(t, false)
	if cfg2 := pinnedTLSConfig(other.Leaf, ""); cfg2 != nil {
		if _, err := httpGet(context.Background(), p, loopback, port, "", "/", cfg2, "http.root"); err == nil {
			t.Fatal("pinned config trusted another certificate")
		}
	}
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func TestPlainTextPortIsNotTLS(t *testing.T) {
	port := serve(t, func(c net.Conn) { io.WriteString(c, "SSH-2.0-OpenSSH_7.4\r\n") })
	if _, ok := probeTLS(context.Background(), testProber(t), loopback, port, ""); ok {
		t.Fatal("SSH banner treated as TLS")
	}
}

func TestSSHBanner(t *testing.T) {
	port := serve(t, func(c net.Conn) { io.WriteString(c, "SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7\r\n") })
	banner, err := grabBanner(context.Background(), testProber(t), loopback, port)
	if err != nil {
		t.Fatal(err)
	}
	var pr PortResult
	if fs := checkSSHBanner("127.0.0.1", port, banner, &pr); len(fs) != 0 {
		t.Errorf("findings %v", fs)
	}
	if pr.Service != "ssh" || pr.Product != "OpenSSH" || pr.Version != "7.4p1" || pr.CPE != "cpe:2.3:a:openbsd:openssh:7.4p1:*:*:*:*:*:*:*" {
		t.Fatalf("fingerprint %+v", pr)
	}
	var v1 PortResult
	requireFindings(t, checkSSHBanner("h", 22, "SSH-1.5-OldServer\r\n", &v1), "ssh.protocol_v1")
}

// fakeSMB answers SMB2 NEGOTIATE (signing enabled, not required, 3.0.2)
// and, when smb1 is set, accepts the SMB1 dialect NT LM 0.12.
func fakeSMB(t *testing.T, smb1, signingRequired bool) int {
	return serve(t, func(c net.Conn) {
		h := make([]byte, 4)
		if _, err := io.ReadFull(c, h); err != nil {
			return
		}
		msg := make([]byte, int(h[1])<<16|int(h[2])<<8|int(h[3]))
		if _, err := io.ReadFull(c, msg); err != nil {
			return
		}
		switch {
		case msg[0] == 0xfe:
			hdr := make([]byte, 64)
			copy(hdr, []byte{0xfe, 'S', 'M', 'B'})
			binary.LittleEndian.PutUint16(hdr[4:], 64)
			body := make([]byte, 64)
			binary.LittleEndian.PutUint16(body[0:], 65)
			mode := uint16(0x01)
			if signingRequired {
				mode |= 0x02
			}
			binary.LittleEndian.PutUint16(body[2:], mode)
			binary.LittleEndian.PutUint16(body[4:], 0x0302)
			c.Write(netbios(append(hdr, body...)))
		case msg[0] == 0xff && smb1:
			hdr := make([]byte, 32)
			copy(hdr, []byte{0xff, 'S', 'M', 'B', 0x72})
			body := append([]byte{17}, make([]byte, 34+2)...) // WordCount 17, DialectIndex 0
			c.Write(netbios(append(hdr, body...)))
		}
	})
}

func TestSMBNegotiate(t *testing.T) {
	var pr PortResult
	fs := checkSMB(context.Background(), testProber(t), HostAddr{Addr: loopback}, fakeSMB(t, true, false), &pr)
	requireFindings(t, fs, "smb.v1_enabled", "smb.signing_not_required")
	if pr.Service != "smb" || pr.Version != "3.0.2" {
		t.Errorf("fingerprint %+v", pr)
	}
	var pr2 PortResult
	if fs := checkSMB(context.Background(), testProber(t), HostAddr{Addr: loopback}, fakeSMB(t, false, true), &pr2); len(fs) != 0 {
		t.Errorf("hardened SMB: %v", fs)
	}
	// Requests are pure negotiates: SMB2 header command 0, SMB1 command 0x72.
	if req := smb2Negotiate(); req[4] != 0xfe || binary.LittleEndian.Uint16(req[4+12:]) != 0 {
		t.Error("SMB2 request is not a NEGOTIATE")
	}
	if req := smb1Negotiate(); req[8] != 0x72 {
		t.Error("SMB1 request is not a NEGOTIATE")
	}
}

// httpServer: a plain HTTP server with no security headers, the nginx
// default page and an exposed .git directory.
func httpServer(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var methods []string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		if r.Method != http.MethodGet {
			t.Errorf("scanner sent %s", r.Method)
		}
		w.Header().Set("Server", "Apache/2.4.29 (Ubuntu)")
		switch r.URL.Path {
		case "/":
			io.WriteString(w, "<title>Apache2 Ubuntu Default Page: It works</title> Apache2 Ubuntu Default Page")
		case "/.git/HEAD":
			io.WriteString(w, "ref: refs/heads/main\n")
		default:
			// A catch-all 200 must not produce findings by itself.
			io.WriteString(w, "<html>catch all</html>")
		}
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().(*net.TCPAddr).Port
}

func TestHTTPChecks(t *testing.T) {
	port := httpServer(t)
	var pr PortResult
	fs := checkHTTP(context.Background(), testProber(t), HostAddr{Addr: loopback}, port, nil, &pr)
	requireFindings(t, fs, "http.security_headers", "http.default_page", "http.exposed_git")
	got := findingIDs(fs)
	for _, id := range []string{"http.server_status", "http.phpmyadmin", "http.actuator_env", "http.exposed_dotenv", "http.tomcat_manager"} {
		if _, ok := got[id]; ok {
			t.Errorf("catch-all page reported as %s", id)
		}
	}
	if strings.Contains(got["http.security_headers"].Evidence, "Strict-Transport-Security") {
		t.Error("HSTS required over plain HTTP")
	}
	if pr.CPE != "cpe:2.3:a:apache:http_server:2.4.29:*:*:*:*:*:*:*" {
		t.Errorf("CPE %q", pr.CPE)
	}
}

func TestRedisNoAuth(t *testing.T) {
	open := serve(t, func(c net.Conn) {
		line, _ := bufio.NewReader(c).ReadString('\n')
		if line != "INFO server\r\n" {
			c.Write([]byte("-ERR unexpected\r\n"))
			return
		}
		body := "# Server\r\nredis_version:7.2.4\r\nredis_mode:standalone\r\n"
		c.Write([]byte("$" + strconv.Itoa(len(body)) + "\r\n" + body + "\r\n"))
	})
	var pr PortResult
	fs := checkRedis(context.Background(), testProber(t), HostAddr{Addr: loopback}, open, &pr)
	requireFindings(t, fs, "redis.no_auth")
	if pr.CPE != "cpe:2.3:a:redis:redis:7.2.4:*:*:*:*:*:*:*" {
		t.Errorf("CPE %q", pr.CPE)
	}
	protected := serve(t, func(c net.Conn) {
		bufio.NewReader(c).ReadString('\n')
		c.Write([]byte("-NOAUTH Authentication required.\r\n"))
	})
	var pr2 PortResult
	if fs := checkRedis(context.Background(), testProber(t), HostAddr{Addr: loopback}, protected, &pr2); len(fs) != 0 || pr2.Service != "redis" {
		t.Errorf("protected redis: %v %+v", fs, pr2)
	}
}

func TestFTPAnonymousOnlyWhenAllowed(t *testing.T) {
	var mu sync.Mutex
	var users []string
	port := serve(t, func(c net.Conn) {
		io.WriteString(c, "220 (vsFTPd 2.3.4)\r\n")
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "USER "):
				mu.Lock()
				users = append(users, strings.TrimSpace(line[5:]))
				mu.Unlock()
				io.WriteString(c, "331 Please specify the password.\r\n")
			case strings.HasPrefix(line, "PASS "):
				io.WriteString(c, "230 Login successful.\r\n")
			case strings.HasPrefix(line, "QUIT"):
				io.WriteString(c, "221 Goodbye.\r\n")
				return
			}
		}
	})
	p := testProber(t)
	banner, _ := grabBanner(context.Background(), p, loopback, port)
	var pr PortResult
	fs := checkFTP(context.Background(), p, HostAddr{Addr: loopback}, port, banner, false, &pr)
	requireFindings(t, fs, "ftp.cleartext")
	if _, ok := findingIDs(fs)["ftp.anonymous"]; ok || len(users) != 0 {
		t.Fatal("anonymous login attempted without the job allowing it")
	}
	if pr.CPE != "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*" {
		t.Errorf("CPE %q", pr.CPE)
	}
	fs = checkFTP(context.Background(), p, HostAddr{Addr: loopback}, port, banner, true, &pr)
	requireFindings(t, fs, "ftp.anonymous")
	mu.Lock()
	defer mu.Unlock()
	if len(users) != 1 || users[0] != "anonymous" {
		t.Fatalf("logins tried: %v (only anonymous is allowed, never a password guess)", users)
	}
}

func TestRDPWithoutNLA(t *testing.T) {
	reply := func(selected uint32) []byte {
		neg := []byte{0x02, 0, 0x08, 0}
		neg = binary.LittleEndian.AppendUint32(neg, selected)
		x := append([]byte{6 + 8, 0xd0, 0, 0, 0, 0, 0}, neg...)
		return append([]byte{3, 0, 0, byte(4 + len(x))}, x...)
	}
	open := serve(t, func(c net.Conn) {
		b := make([]byte, 19)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		c.Write(reply(binary.LittleEndian.Uint32(b[15:])))
	})
	var pr PortResult
	fs := checkRDP(context.Background(), testProber(t), HostAddr{Addr: loopback}, open, &pr)
	requireFindings(t, fs, "rdp.nla_not_required")
	if fs[0].Severity != SevHigh {
		t.Errorf("standard RDP security accepted, severity %s", fs[0].Severity)
	}
	nla := serve(t, func(c net.Conn) {
		b := make([]byte, 19)
		io.ReadFull(c, b)
		neg := []byte{0x03, 0, 0x08, 0, rdpHybridRequired, 0, 0, 0}
		x := append([]byte{14, 0xd0, 0, 0, 0, 0, 0}, neg...)
		c.Write(append([]byte{3, 0, 0, byte(4 + len(x))}, x...))
	})
	var pr2 PortResult
	if fs := checkRDP(context.Background(), testProber(t), HostAddr{Addr: loopback}, nla, &pr2); len(fs) != 0 || pr2.Service != "rdp" {
		t.Errorf("NLA server: %v %+v", fs, pr2)
	}
}

func TestPostgresAndMySQLGreeting(t *testing.T) {
	port := serve(t, func(c net.Conn) {
		b := make([]byte, 8)
		io.ReadFull(c, b)
		c.Write([]byte("N"))
	})
	var pr PortResult
	requireFindings(t, checkPostgres(context.Background(), testProber(t), HostAddr{Addr: loopback}, port, &pr), "postgres.no_tls")
	greeting := append([]byte{0, 0, 0, 0, 0x0a}, "5.5.5-10.6.12-MariaDB-1:10.6.12+maria~ubu2004\x00rest"...)
	greeting[0] = byte(len(greeting) - 4)
	v, ok := parseMySQLGreeting(greeting)
	var my PortResult
	fingerprintMySQLVersion(v, &my)
	if !ok || my.CPE != "cpe:2.3:a:mariadb:mariadb:10.6.12:*:*:*:*:*:*:*" {
		t.Fatalf("%v %+v", ok, my)
	}
}

func TestMongoNoAuth(t *testing.T) {
	port := serve(t, func(c net.Conn) {
		for i := 0; i < 2; i++ {
			hdr := make([]byte, 16)
			if _, err := io.ReadFull(c, hdr); err != nil {
				return
			}
			rest := make([]byte, binary.LittleEndian.Uint32(hdr)-16)
			io.ReadFull(c, rest)
			var doc []byte
			if strings.Contains(string(rest), "buildInfo") {
				doc = bsonDoc(bsonString("version", "4.4.6"), []byte{0x01, 'o', 'k', 0, 0, 0, 0, 0, 0, 0, 0xf0, 0x3f})
			} else {
				doc = bsonDoc([]byte{0x01, 'o', 'k', 0, 0, 0, 0, 0, 0, 0, 0xf0, 0x3f})
			}
			c.Write(opMsg(int32(i+10), doc))
		}
	})
	var pr PortResult
	requireFindings(t, checkMongo(context.Background(), testProber(t), HostAddr{Addr: loopback}, port, &pr), "mongodb.no_auth")
	if pr.CPE != "cpe:2.3:a:mongodb:mongodb:4.4.6:*:*:*:*:*:*:*" {
		t.Errorf("CPE %q", pr.CPE)
	}
}

func TestLDAPRootDSE(t *testing.T) {
	port := serve(t, func(c net.Conn) {
		b := make([]byte, len(ldapRootDSE))
		io.ReadFull(c, b)
		if string(b) != string(ldapRootDSE) {
			return
		}
		c.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x65, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
	})
	var pr PortResult
	checkLDAP(context.Background(), testProber(t), HostAddr{Addr: loopback}, port, &pr)
	if pr.Service != "ldap" {
		t.Fatalf("%+v", pr)
	}
	if len(ldapRootDSE) != 0x3b+2 {
		t.Fatalf("root DSE request length %d", len(ldapRootDSE))
	}
}

func TestProberRefusesOutOfScopeAndClosedWindow(t *testing.T) {
	p := testProber(t)
	if _, err := p.DialTCP(context.Background(), netip.MustParseAddr("10.9.9.9"), 80, "x"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out of scope: %v", err)
	}
	s, _ := p.Log.Close()
	if s.Count != 1 || s.RefusedScope != 1 {
		t.Fatalf("refusal not audited: %+v", s)
	}
	p = testProber(t)
	p.NotAfter = time.Now().Add(-time.Second)
	if _, err := p.DialTCP(context.Background(), loopback, 80, "x"); !errors.Is(err, ErrWindowClosed) {
		t.Fatalf("closed window: %v", err)
	}
}

func TestLimiterHoldsRate(t *testing.T) {
	l := NewLimiter(1000, 20)
	start := time.Now()
	for i := 0; i < 21; i++ {
		if err := l.Wait(context.Background(), loopback); err != nil {
			t.Fatal(err)
		}
	}
	if el := time.Since(start); el < 900*time.Millisecond {
		t.Fatalf("21 probes to one host at 20/s took %s", el)
	}
	// Another host is not held back by the first one's bucket.
	start = time.Now()
	l.Wait(context.Background(), netip.MustParseAddr("127.0.0.2"))
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("per-host bucket shared")
	}
}

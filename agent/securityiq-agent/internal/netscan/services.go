package netscan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"strings"
)

// Every check below sends only a protocol's own greeting or a read-only
// request (docs/agent/SCANNER.md "Safety"): no authentication attempt
// except the anonymous FTP login a job must allow explicitly, nothing that
// writes, nothing that could exhaust a service.

// readSome reads whatever arrives first (up to n bytes).
func readSome(c net.Conn, n int) ([]byte, error) {
	buf := make([]byte, n)
	k, err := c.Read(buf)
	if k > 0 {
		return buf[:k], nil
	}
	return nil, err
}

// readFull reads exactly n bytes.
func readFull(c net.Conn, n int) ([]byte, error) {
	buf := make([]byte, n)
	_, err := io.ReadFull(c, buf)
	return buf, err
}

// grabBanner connects and returns what the service says first (SSH, FTP,
// SMTP and MySQL greet; others say nothing).
func grabBanner(ctx context.Context, p *Prober, host netip.Addr, port int) (string, error) {
	c, err := p.DialTCP(ctx, host, port, "fingerprint.banner")
	if err != nil {
		return "", err
	}
	defer c.Close()
	b, err := readSome(c, 1024)
	if len(b) == 0 {
		return "", err
	}
	return string(b), nil
}

// ── SSH ─────────────────────────────────────────────────────────────────

func checkSSHBanner(host string, port int, banner string, pr *PortResult) []Finding {
	if !fingerprintSSH(banner, pr) {
		return nil
	}
	if strings.HasPrefix(banner, "SSH-1.") && !strings.HasPrefix(banner, "SSH-1.99") {
		return []Finding{{Host: host, Port: port, Type: TypeMisconfiguration, CheckID: "ssh.protocol_v1",
			Title: "SSH server offers only protocol version 1", Severity: SevHigh, Service: "ssh",
			Evidence: clip(banner, 120), Remediation: "Disable SSH protocol 1; allow protocol 2 only."}}
	}
	return nil
}

// ── FTP ─────────────────────────────────────────────────────────────────

// checkFTP fingerprints an FTP greeting, reports clear-text FTP, and tries
// an anonymous login only when the job allows it.
func checkFTP(ctx context.Context, p *Prober, h HostAddr, port int, banner string, allowAnon bool, pr *PortResult) []Finding {
	pr.Service = "ftp"
	fingerprintGreeting(strings.TrimSpace(banner), ftpProducts, pr)
	host := h.Addr.String()
	out := []Finding{{Host: host, Port: port, Type: TypeExposure, CheckID: "ftp.cleartext",
		Title: "FTP service accepts clear-text logins", Severity: SevMedium, Service: "ftp",
		Evidence: clip(strings.TrimSpace(banner), 120), CPE: pr.CPE,
		Remediation: "Replace FTP with SFTP or FTPS, or restrict the service to the hosts that need it."}}
	if !allowAnon {
		return out
	}
	c, err := p.DialTCP(ctx, h.Addr, port, "weakconfig.ftp_anonymous")
	if err != nil {
		return out
	}
	defer c.Close()
	r := bufio.NewReader(c)
	if code, _ := ftpReply(r); code != 220 {
		return out
	}
	if _, err := c.Write([]byte("USER anonymous\r\n")); err != nil {
		return out
	}
	code, _ := ftpReply(r)
	if code == 331 {
		if _, err := c.Write([]byte("PASS securityiq-scanner@invalid\r\n")); err != nil {
			return out
		}
		code, _ = ftpReply(r)
	}
	_, _ = c.Write([]byte("QUIT\r\n"))
	if code == 230 {
		out = append(out, Finding{Host: host, Port: port, Type: TypeMisconfiguration, CheckID: "ftp.anonymous",
			Title: "FTP server allows anonymous login", Severity: SevHigh, Service: "ftp",
			Evidence: "USER anonymous accepted (230)", Remediation: "Disable anonymous FTP access."})
	}
	return out
}

// ftpReply reads one (possibly multi-line) FTP reply and returns its code.
func ftpReply(r *bufio.Reader) (int, string) {
	var first string
	for i := 0; i < 50; i++ {
		line, err := r.ReadString('\n')
		if first == "" {
			first = line
		}
		if len(line) >= 4 && line[3] == ' ' {
			var code int
			fmt.Sscanf(line[:3], "%d", &code)
			return code, first
		}
		if err != nil {
			return 0, first
		}
	}
	return 0, first
}

// ── SMTP ────────────────────────────────────────────────────────────────

func checkSMTP(ctx context.Context, p *Prober, h HostAddr, port int, banner string, pr *PortResult) []Finding {
	pr.Service = "smtp"
	fingerprintGreeting(strings.TrimSpace(banner), smtpProducts, pr)
	if port != 25 && port != 587 {
		return nil
	}
	c, err := p.DialTCP(ctx, h.Addr, port, "fingerprint.smtp_ehlo")
	if err != nil {
		return nil
	}
	defer c.Close()
	r := bufio.NewReader(c)
	if code, _ := ftpReply(r); code != 220 {
		return nil
	}
	if _, err := c.Write([]byte("EHLO securityiq-scanner.invalid\r\n")); err != nil {
		return nil
	}
	starttls := false
	for i := 0; i < 50; i++ {
		line, err := r.ReadString('\n')
		if strings.Contains(strings.ToUpper(line), "STARTTLS") {
			starttls = true
		}
		if err != nil || (len(line) >= 4 && line[3] == ' ') {
			break
		}
	}
	_, _ = c.Write([]byte("QUIT\r\n"))
	if !starttls {
		return []Finding{{Host: h.Addr.String(), Port: port, Type: TypeMisconfiguration, CheckID: "smtp.no_starttls",
			Title: "SMTP server does not offer STARTTLS", Severity: SevLow, Service: "smtp",
			Evidence: "EHLO response has no STARTTLS", Remediation: "Enable STARTTLS with a valid certificate."}}
	}
	return nil
}

// ── Telnet ──────────────────────────────────────────────────────────────

func telnetFinding(host string, port int) Finding {
	return Finding{Host: host, Port: port, Type: TypeExposure, CheckID: "telnet.open",
		Title: "Telnet service is reachable", Severity: SevHigh, Service: "telnet",
		Evidence:    fmt.Sprintf("TCP %d open", port),
		Remediation: "Disable Telnet and use SSH; it sends credentials in clear text."}
}

// ── MySQL ───────────────────────────────────────────────────────────────

// parseMySQLGreeting reads the server version from a handshake packet.
func parseMySQLGreeting(b []byte) (version string, ok bool) {
	if len(b) < 6 {
		return "", false
	}
	n := int(b[0]) | int(b[1])<<8 | int(b[2])<<16
	payload := b[4:]
	if n <= 0 || n > len(payload)+4096 {
		return "", false
	}
	switch payload[0] {
	case 0x0a: // protocol 10
		end := bytes.IndexByte(payload[1:], 0)
		if end <= 0 {
			return "", false
		}
		return string(payload[1 : 1+end]), true
	case 0xff: // error packet (e.g. host not allowed): still MySQL
		return "", true
	}
	return "", false
}

// ── PostgreSQL ──────────────────────────────────────────────────────────

func checkPostgres(ctx context.Context, p *Prober, h HostAddr, port int, pr *PortResult) []Finding {
	c, err := p.DialTCP(ctx, h.Addr, port, "fingerprint.postgres_sslrequest")
	if err != nil {
		return nil
	}
	defer c.Close()
	// SSLRequest: length 8, code 80877103. Read one byte: 'S' or 'N'.
	req := []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}
	if _, err := c.Write(req); err != nil {
		return nil
	}
	b, _ := readSome(c, 1)
	if len(b) != 1 || (b[0] != 'S' && b[0] != 'N') {
		return nil
	}
	pr.Service, pr.Product = "postgresql", "PostgreSQL"
	if b[0] == 'N' {
		return []Finding{{Host: h.Addr.String(), Port: port, Type: TypeMisconfiguration, CheckID: "postgres.no_tls",
			Title: "PostgreSQL does not offer TLS", Severity: SevLow, Service: "postgresql",
			Evidence: "SSLRequest answered 'N'", Remediation: "Enable ssl = on with a certificate and require hostssl in pg_hba.conf."}}
	}
	pr.TLS = true
	return nil
}

// ── Redis ───────────────────────────────────────────────────────────────

// checkRedis sends the read-only INFO server. A reply means no password.
func checkRedis(ctx context.Context, p *Prober, h HostAddr, port int, pr *PortResult) []Finding {
	c, err := p.DialTCP(ctx, h.Addr, port, "weakconfig.redis_info")
	if err != nil {
		return nil
	}
	defer c.Close()
	if _, err := c.Write([]byte("INFO server\r\n")); err != nil {
		return nil
	}
	var buf bytes.Buffer
	for buf.Len() < 16<<10 {
		b, err := readSome(c, 4096)
		buf.Write(b)
		if err != nil || len(b) == 0 || (buf.Len() > 0 && buf.Bytes()[0] == '-') || bytes.Contains(buf.Bytes(), []byte("\r\n\r\n")) {
			break
		}
		if bytes.Contains(buf.Bytes(), []byte("redis_version:")) && bytes.HasSuffix(buf.Bytes(), []byte("\r\n")) {
			break
		}
	}
	s := buf.String()
	switch {
	case strings.HasPrefix(s, "-NOAUTH"), strings.HasPrefix(s, "-ERR") && strings.Contains(strings.ToLower(s), "auth"),
		strings.HasPrefix(s, "-DENIED"):
		pr.Service, pr.Product = "redis", "Redis"
		return nil
	case strings.HasPrefix(s, "$") && strings.Contains(s, "redis_version:"):
		pr.Service = "redis"
		version := ""
		for _, line := range strings.Split(s, "\r\n") {
			if strings.HasPrefix(line, "redis_version:") {
				version = strings.TrimPrefix(line, "redis_version:")
			}
		}
		applyProduct(pr, product{"Redis", "redis", "redis"}, version)
		pr.Banner = clip("redis_version:"+version, 120)
		return []Finding{{Host: h.Addr.String(), Port: port, Type: TypeExposure, CheckID: "redis.no_auth",
			Title: "Redis accepts commands without authentication", Severity: SevCritical, Service: "redis", CPE: pr.CPE,
			Evidence:    "INFO server answered without AUTH (redis_version " + clip(version, 32) + ")",
			Remediation: "Set requirepass or ACL users, bind Redis to trusted interfaces and keep protected-mode on."}}
	}
	return nil
}

// ── MongoDB ─────────────────────────────────────────────────────────────

func bsonDoc(elems ...[]byte) []byte {
	body := bytes.Join(elems, nil)
	out := make([]byte, 4, 5+len(body))
	binary.LittleEndian.PutUint32(out, uint32(5+len(body)))
	out = append(out, body...)
	return append(out, 0)
}

func bsonInt32(name string, v int32) []byte {
	b := append([]byte{0x10}, name...)
	b = append(b, 0)
	return binary.LittleEndian.AppendUint32(b, uint32(v))
}

func bsonString(name, v string) []byte {
	b := append([]byte{0x02}, name...)
	b = append(b, 0)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(v)+1))
	b = append(b, v...)
	return append(b, 0)
}

func bsonBool(name string, v bool) []byte {
	b := append([]byte{0x08}, name...)
	b = append(b, 0)
	if v {
		return append(b, 1)
	}
	return append(b, 0)
}

// opMsg wraps one BSON command in an OP_MSG.
func opMsg(id int32, doc []byte) []byte {
	msg := make([]byte, 16, 21+len(doc))
	binary.LittleEndian.PutUint32(msg[0:], uint32(21+len(doc)))
	binary.LittleEndian.PutUint32(msg[4:], uint32(id))
	binary.LittleEndian.PutUint32(msg[12:], 2013)
	msg = append(msg, 0, 0, 0, 0, 0) // flagBits, section kind 0
	return append(msg, doc...)
}

// bsonFields returns the top-level string and numeric fields of a document.
func bsonFields(doc []byte) (strs map[string]string, nums map[string]float64) {
	strs, nums = map[string]string{}, map[string]float64{}
	if len(doc) < 5 {
		return
	}
	n := int(binary.LittleEndian.Uint32(doc))
	if n > len(doc) || n < 5 {
		return
	}
	i := 4
	for i < n-1 {
		t := doc[i]
		i++
		end := bytes.IndexByte(doc[i:], 0)
		if end < 0 {
			return
		}
		name := string(doc[i : i+end])
		i += end + 1
		switch t {
		case 0x01:
			if i+8 > n {
				return
			}
			nums[name] = math.Float64frombits(binary.LittleEndian.Uint64(doc[i:]))
			i += 8
		case 0x02:
			if i+4 > n {
				return
			}
			l := int(binary.LittleEndian.Uint32(doc[i:]))
			if l < 1 || i+4+l > n {
				return
			}
			strs[name] = string(doc[i+4 : i+4+l-1])
			i += 4 + l
		case 0x03, 0x04:
			if i+4 > n {
				return
			}
			l := int(binary.LittleEndian.Uint32(doc[i:]))
			if l < 5 || i+l > n {
				return
			}
			i += l
		case 0x05:
			if i+4 > n {
				return
			}
			l := int(binary.LittleEndian.Uint32(doc[i:]))
			if l < 0 || i+5+l > n {
				return
			}
			i += 5 + l
		case 0x07:
			i += 12
		case 0x08:
			i++
		case 0x09, 0x11, 0x12:
			if t == 0x12 && i+8 <= n {
				nums[name] = float64(int64(binary.LittleEndian.Uint64(doc[i:])))
			}
			i += 8
		case 0x0a:
		case 0x10:
			if i+4 > n {
				return
			}
			nums[name] = float64(int32(binary.LittleEndian.Uint32(doc[i:])))
			i += 4
		default:
			return
		}
	}
	return
}

// mongoCommand sends one command and returns the reply's body document.
func mongoCommand(c net.Conn, id int32, doc []byte) ([]byte, error) {
	if _, err := c.Write(opMsg(id, doc)); err != nil {
		return nil, err
	}
	hdr, err := readFull(c, 16)
	if err != nil {
		return nil, err
	}
	l := int(binary.LittleEndian.Uint32(hdr))
	if l < 21 || l > maxRead || binary.LittleEndian.Uint32(hdr[12:]) != 2013 {
		return nil, fmt.Errorf("not an OP_MSG reply")
	}
	rest, err := readFull(c, l-16)
	if err != nil {
		return nil, err
	}
	if rest[4] != 0 {
		return nil, fmt.Errorf("unexpected section kind")
	}
	return rest[5:], nil
}

// checkMongo asks buildInfo (version) and the read-only listDatabases with
// nameOnly: an answer with ok:1 means no authentication is enforced. Only
// the count is kept, never the names.
func checkMongo(ctx context.Context, p *Prober, h HostAddr, port int, pr *PortResult) []Finding {
	c, err := p.DialTCP(ctx, h.Addr, port, "weakconfig.mongodb_handshake")
	if err != nil {
		return nil
	}
	defer c.Close()
	reply, err := mongoCommand(c, 1, bsonDoc(bsonInt32("buildInfo", 1), bsonString("$db", "admin")))
	if err != nil {
		return nil
	}
	strs, _ := bsonFields(reply)
	pr.Service = "mongodb"
	applyProduct(pr, product{"MongoDB", "mongodb", "mongodb"}, strs["version"])
	reply, err = mongoCommand(c, 2, bsonDoc(bsonInt32("listDatabases", 1), bsonBool("nameOnly", true), bsonString("$db", "admin")))
	if err != nil {
		return nil
	}
	_, nums := bsonFields(reply)
	if nums["ok"] == 1 {
		return []Finding{{Host: h.Addr.String(), Port: port, Type: TypeExposure, CheckID: "mongodb.no_auth",
			Title: "MongoDB answers without authentication", Severity: SevCritical, Service: "mongodb", CPE: pr.CPE,
			Evidence:    "listDatabases (nameOnly) succeeded without credentials",
			Remediation: "Enable authorization (security.authorization: enabled) and bind to trusted interfaces."}}
	}
	return nil
}

// ── LDAP ────────────────────────────────────────────────────────────────

// ldapRootDSE is an anonymous base-scope search of the root DSE for
// supportedLDAPVersion: the standard, read-only LDAP greeting.
var ldapRootDSE = append(append(append([]byte{
	0x30, 0x3b, 0x02, 0x01, 0x01, 0x63, 0x36,
	0x04, 0x00, 0x0a, 0x01, 0x00, 0x0a, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x05, 0x01, 0x01, 0x00,
	0x87, 0x0b}, "objectClass"...), 0x30, 0x16, 0x04, 0x14), "supportedLDAPVersion"...)

func checkLDAP(ctx context.Context, p *Prober, h HostAddr, port int, pr *PortResult) []Finding {
	c, err := p.DialTCP(ctx, h.Addr, port, "fingerprint.ldap_rootdse")
	if err != nil {
		return nil
	}
	defer c.Close()
	if _, err := c.Write(ldapRootDSE); err != nil {
		return nil
	}
	b, _ := readSome(c, 4096)
	if isLDAPResponse(b) {
		pr.Service, pr.Product = "ldap", "LDAP"
	}
	return nil
}

// isLDAPResponse: SEQUENCE, messageID 1, then searchResEntry or searchResDone.
func isLDAPResponse(b []byte) bool {
	if len(b) < 7 || b[0] != 0x30 {
		return false
	}
	i := 2
	if b[1]&0x80 != 0 {
		i = 2 + int(b[1]&0x7f)
	}
	if i+3 > len(b) || b[i] != 0x02 || b[i+1] != 0x01 || b[i+2] != 0x01 {
		return false
	}
	i += 3
	return i < len(b) && (b[i] == 0x64 || b[i] == 0x65)
}

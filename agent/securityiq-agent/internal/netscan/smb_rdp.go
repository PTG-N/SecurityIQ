package netscan

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
)

// ── SMB ─────────────────────────────────────────────────────────────────
//
// Two NEGOTIATE requests, nothing else: no session setup, no
// authentication, no tree connect.

// smb2Negotiate is an SMB2 NEGOTIATE offering 2.0.2, 2.1, 3.0 and 3.0.2
// (3.1.1 is left out so no negotiate contexts are needed).
func smb2Negotiate() []byte {
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	hdr := make([]byte, 64)
	copy(hdr, []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(hdr[4:], 64) // StructureSize
	binary.LittleEndian.PutUint16(hdr[14:], 1) // CreditRequest
	body := make([]byte, 36)
	binary.LittleEndian.PutUint16(body[0:], 36)
	binary.LittleEndian.PutUint16(body[2:], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(body[4:], 1) // signing enabled
	copy(body[12:28], []byte("securityiq-scan!"))
	for _, d := range dialects {
		body = binary.LittleEndian.AppendUint16(body, d)
	}
	return netbios(append(hdr, body...))
}

// smb1Negotiate offers only the SMB1 dialect "NT LM 0.12". A server that
// selects it has SMBv1 enabled.
func smb1Negotiate() []byte {
	hdr := make([]byte, 32)
	copy(hdr, []byte{0xff, 'S', 'M', 'B', 0x72})
	hdr[9] = 0x18                                   // Flags: case-insensitive, canonicalised paths
	binary.LittleEndian.PutUint16(hdr[10:], 0xc001) // Flags2: unicode, NT status, long names
	binary.LittleEndian.PutUint16(hdr[26:], 0xfeff) // PID low
	dialect := append([]byte{0x02}, "NT LM 0.12\x00"...)
	body := []byte{0} // WordCount
	body = binary.LittleEndian.AppendUint16(body, uint16(len(dialect)))
	body = append(body, dialect...)
	return netbios(append(hdr, body...))
}

func netbios(msg []byte) []byte {
	n := len(msg)
	return append([]byte{0, byte(n >> 16), byte(n >> 8), byte(n)}, msg...)
}

// smbExchange sends one request and returns the SMB message of the reply.
func smbExchange(ctx context.Context, p *Prober, host netip.Addr, port int, check string, req []byte) ([]byte, error) {
	c, err := p.DialTCP(ctx, host, port, check)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	h, err := readFull(c, 4)
	if err != nil {
		return nil, err
	}
	n := int(h[1])<<16 | int(h[2])<<8 | int(h[3])
	if h[0] != 0 || n < 4 || n > maxRead-4 {
		return nil, fmt.Errorf("not an SMB reply")
	}
	return readFull(c, n)
}

// SMBNegotiation is what the two negotiates showed.
type SMBNegotiation struct {
	SMB2            bool
	Dialect         uint16
	SigningRequired bool
	SMB1            bool
}

// parseSMB2NegotiateResponse reads dialect and security mode.
func parseSMB2NegotiateResponse(b []byte) (dialect uint16, signingRequired bool, ok bool) {
	if len(b) < 64+6 || b[0] != 0xfe || string(b[1:4]) != "SMB" {
		return 0, false, false
	}
	if binary.LittleEndian.Uint32(b[8:]) != 0 { // NT status
		return 0, false, false
	}
	body := b[64:]
	if binary.LittleEndian.Uint16(body[0:]) != 65 {
		return 0, false, false
	}
	mode := binary.LittleEndian.Uint16(body[2:])
	return binary.LittleEndian.Uint16(body[4:]), mode&0x02 != 0, true
}

// parseSMB1NegotiateResponse reports whether the server chose NT LM 0.12.
func parseSMB1NegotiateResponse(b []byte) bool {
	if len(b) < 32+3 || b[0] != 0xff || string(b[1:4]) != "SMB" || b[4] != 0x72 {
		return false
	}
	if binary.LittleEndian.Uint32(b[5:]) != 0 {
		return false
	}
	wc := b[32]
	return wc >= 1 && binary.LittleEndian.Uint16(b[33:]) == 0
}

func smbDialectName(d uint16) string {
	switch d {
	case 0x0202:
		return "2.0.2"
	case 0x0210:
		return "2.1"
	case 0x0300:
		return "3.0"
	case 0x0302:
		return "3.0.2"
	case 0x0311:
		return "3.1.1"
	}
	return fmt.Sprintf("0x%04x", d)
}

func checkSMB(ctx context.Context, p *Prober, h HostAddr, port int, pr *PortResult) []Finding {
	var n SMBNegotiation
	if b, err := smbExchange(ctx, p, h.Addr, port, "weakconfig.smb2_negotiate", smb2Negotiate()); err == nil {
		n.Dialect, n.SigningRequired, n.SMB2 = parseSMB2NegotiateResponse(b)
	}
	if b, err := smbExchange(ctx, p, h.Addr, port, "weakconfig.smb1_negotiate", smb1Negotiate()); err == nil {
		n.SMB1 = parseSMB1NegotiateResponse(b)
	}
	if !n.SMB2 && !n.SMB1 {
		return nil
	}
	pr.Service, pr.Product = "smb", "SMB"
	if n.SMB2 {
		pr.Version = smbDialectName(n.Dialect)
	}
	host := h.Addr.String()
	var out []Finding
	if n.SMB1 {
		out = append(out, Finding{Host: host, Port: port, Type: TypeMisconfiguration, CheckID: "smb.v1_enabled",
			Title: "SMBv1 is enabled", Severity: SevHigh, Service: "smb",
			Evidence:    "NEGOTIATE offering only NT LM 0.12 was accepted",
			Remediation: "Disable SMB1 (Set-SmbServerConfiguration -EnableSMB1Protocol $false; or remove the SMB1 feature)."})
	}
	if n.SMB2 && !n.SigningRequired {
		out = append(out, Finding{Host: host, Port: port, Type: TypeMisconfiguration, CheckID: "smb.signing_not_required",
			Title: "SMB signing is not required", Severity: SevMedium, Service: "smb",
			Evidence:    "SMB2 NEGOTIATE response: dialect " + smbDialectName(n.Dialect) + ", signing required flag not set",
			Remediation: "Require SMB signing (RequireSecuritySignature) on servers and domain controllers."})
	}
	return out
}

// ── RDP ─────────────────────────────────────────────────────────────────
//
// X.224 Connection Requests with an RDP negotiation request, nothing more.

const (
	rdpProtocolRDP    = 0
	rdpProtocolSSL    = 1
	rdpHybridRequired = 5
)

func rdpConnectionRequest(requested uint32) []byte {
	neg := []byte{0x01, 0x00, 0x08, 0x00}
	neg = binary.LittleEndian.AppendUint32(neg, requested)
	x224 := append([]byte{byte(6 + len(neg)), 0xe0, 0, 0, 0, 0, 0}, neg...)
	n := 4 + len(x224)
	return append([]byte{0x03, 0x00, byte(n >> 8), byte(n)}, x224...)
}

// rdpNegotiation is the server's answer: selected protocol or failure code.
type rdpNegotiation struct {
	ok       bool
	selected uint32
	failure  uint32
	legacy   bool // a connection confirm without negotiation data
}

func parseRDPConfirm(b []byte) rdpNegotiation {
	if len(b) < 11 || b[0] != 0x03 || b[5] != 0xd0 {
		return rdpNegotiation{}
	}
	if len(b) < 19 {
		return rdpNegotiation{ok: true, legacy: true}
	}
	neg := b[11:]
	switch neg[0] {
	case 0x02:
		return rdpNegotiation{ok: true, selected: binary.LittleEndian.Uint32(neg[4:])}
	case 0x03:
		return rdpNegotiation{ok: true, failure: binary.LittleEndian.Uint32(neg[4:])}
	}
	return rdpNegotiation{}
}

func rdpAsk(ctx context.Context, p *Prober, host netip.Addr, port int, requested uint32) rdpNegotiation {
	c, err := p.DialTCP(ctx, host, port, "weakconfig.rdp_negotiate")
	if err != nil {
		return rdpNegotiation{}
	}
	defer c.Close()
	if _, err := c.Write(rdpConnectionRequest(requested)); err != nil {
		return rdpNegotiation{}
	}
	b, _ := readSome(c, 512)
	return parseRDPConfirm(b)
}

func checkRDP(ctx context.Context, p *Prober, h HostAddr, port int, pr *PortResult) []Finding {
	tlsOnly := rdpAsk(ctx, p, h.Addr, port, rdpProtocolSSL)
	if !tlsOnly.ok {
		return nil
	}
	pr.Service, pr.Product = "rdp", "Remote Desktop"
	if tlsOnly.failure == rdpHybridRequired {
		return nil // NLA (CredSSP) is enforced
	}
	legacy := rdpAsk(ctx, p, h.Addr, port, rdpProtocolRDP)
	allowsTLS := tlsOnly.failure == 0 && !tlsOnly.legacy && tlsOnly.selected == rdpProtocolSSL
	allowsStandard := legacy.ok && legacy.failure == 0 && (legacy.legacy || legacy.selected == rdpProtocolRDP)
	if !allowsTLS && !allowsStandard {
		return nil
	}
	f := Finding{Host: h.Addr.String(), Port: port, Type: TypeMisconfiguration, CheckID: "rdp.nla_not_required",
		Title: "RDP does not require Network Level Authentication", Severity: SevMedium, Service: "rdp",
		Evidence:    "server accepted a connection request without CredSSP (TLS only)",
		Remediation: "Require NLA (UserAuthentication = 1) for Remote Desktop."}
	if allowsStandard {
		f.Severity = SevHigh
		f.Evidence = "server accepted standard RDP security (no TLS, no NLA)"
	}
	return []Finding{f}
}

package firewall

// NFLOG message parsing (Linux, HOST-FIREWALL.md section 7). No build tag:
// the parser is unit-tested on every runner; nflog_linux.go owns the socket.

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// Netlink and nfnetlink_log constants (linux/netlink.h, linux/netfilter/
// nfnetlink.h, linux/netfilter/nfnetlink_log.h).
const (
	nlmsgHdrLen        = 16
	nlmsgError         = 2
	nlmsgDone          = 3
	nfnlSubsysULOG     = 4
	nfulnlMsgPacket    = 0
	nfulnlMsgConfig    = 1
	nfulaPacketHdr     = 1
	nfulaPayload       = 9
	nfulaPrefix        = 10
	nfulaCfgCmd        = 1
	nfulaCfgMode       = 2
	nfulnlCfgCmdBind   = 1
	nfulnlCfgCmdUnbind = 2
	nfulnlCopyPacket   = 2
	nfInetLocalIn      = 1
	nfInetLocalOut     = 3
	nlaTypeMask        = 0x3fff
)

func nlaAlign(n int) int { return (n + 3) &^ 3 }

// parseNflog parses one recv buffer of netlink messages and returns the
// logged packets whose prefix is ours ("siqfw:"). Malformed messages are
// skipped, never trusted.
func parseNflog(buf []byte) []blockEvent {
	var out []blockEvent
	ne := binary.NativeEndian
	for len(buf) >= nlmsgHdrLen {
		l := int(ne.Uint32(buf[0:4]))
		typ := ne.Uint16(buf[4:6])
		if l < nlmsgHdrLen || l > len(buf) {
			return out
		}
		msg := buf[nlmsgHdrLen:l]
		buf = buf[min(nlaAlign(l), len(buf)):]
		if typ != nfnlSubsysULOG<<8|nfulnlMsgPacket || len(msg) < 4 {
			continue
		}
		family := msg[0]
		attrs := msg[4:]
		var ev blockEvent
		var payload []byte
		hook := -1
		for len(attrs) >= 4 {
			al := int(ne.Uint16(attrs[0:2]))
			at := ne.Uint16(attrs[2:4]) & nlaTypeMask
			if al < 4 || al > len(attrs) {
				break
			}
			val := attrs[4:al]
			switch at {
			case nfulaPacketHdr:
				if len(val) >= 3 {
					hook = int(val[2])
				}
			case nfulaPrefix:
				ev.Prefix = strings.TrimRight(string(val), "\x00")
			case nfulaPayload:
				payload = val
			}
			attrs = attrs[min(nlaAlign(al), len(attrs)):]
		}
		if !strings.HasPrefix(ev.Prefix, "siqfw:") || payload == nil {
			continue
		}
		switch hook {
		case nfInetLocalIn:
			ev.Inbound = true
		case nfInetLocalOut:
		default:
			continue
		}
		if !parseL3(payload, family, &ev) {
			continue
		}
		out = append(out, ev)
	}
	return out
}

// parseL3 reads protocol, addresses and ports from an IPv4 or IPv6 packet.
func parseL3(p []byte, family byte, ev *blockEvent) bool {
	var proto byte
	var l4 []byte
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		ihl := int(p[0]&0x0f) * 4
		if ihl < 20 || len(p) < ihl {
			return false
		}
		proto = p[9]
		ev.Src = netip.AddrFrom4([4]byte(p[12:16]))
		ev.Dst = netip.AddrFrom4([4]byte(p[16:20]))
		l4 = p[ihl:]
	case len(p) >= 40 && p[0]>>4 == 6:
		proto = p[6] // extension headers are not followed: ports stay 0
		ev.Src = netip.AddrFrom16([16]byte(p[8:24]))
		ev.Dst = netip.AddrFrom16([16]byte(p[24:40]))
		l4 = p[40:]
	default:
		return false
	}
	_ = family
	switch proto {
	case ipProtoTCP:
		ev.Proto = protoTCP
	case ipProtoUDP:
		ev.Proto = protoUDP
	case ipProtoICMP:
		ev.Proto = protoICMP
	case ipProtoICMPv6:
		ev.Proto = protoICMPv6
	default:
		ev.Proto = "other"
	}
	if (proto == ipProtoTCP || proto == ipProtoUDP) && len(l4) >= 4 {
		ev.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		ev.DstPort = binary.BigEndian.Uint16(l4[2:4])
	}
	return true
}

// nlAttr appends one netlink attribute.
func nlAttr(b []byte, typ uint16, val []byte) []byte {
	ne := binary.NativeEndian
	var h [4]byte
	ne.PutUint16(h[0:2], uint16(4+len(val)))
	ne.PutUint16(h[2:4], typ)
	b = append(b, h[:]...)
	b = append(b, val...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// nflogConfigMsg builds an NFULNL_MSG_CONFIG request for group with attrs.
func nflogConfigMsg(seq uint32, family byte, group uint16, attrs []byte) []byte {
	ne := binary.NativeEndian
	body := []byte{family, 0, byte(group >> 8), byte(group)} // nfgenmsg, res_id big-endian
	body = append(body, attrs...)
	h := make([]byte, nlmsgHdrLen)
	ne.PutUint32(h[0:4], uint32(nlmsgHdrLen+len(body)))
	ne.PutUint16(h[4:6], nfnlSubsysULOG<<8|nfulnlMsgConfig)
	ne.PutUint16(h[6:8], 0x1|0x4) // NLM_F_REQUEST | NLM_F_ACK
	ne.PutUint32(h[8:12], seq)
	return append(h, body...)
}

// nlAckError returns the errno of an NLMSG_ERROR ack for seq (0 = success),
// and whether buf held one.
func nlAckError(buf []byte, seq uint32) (int32, bool) {
	ne := binary.NativeEndian
	for len(buf) >= nlmsgHdrLen {
		l := int(ne.Uint32(buf[0:4]))
		if l < nlmsgHdrLen || l > len(buf) {
			return 0, false
		}
		if ne.Uint16(buf[4:6]) == nlmsgError && ne.Uint32(buf[8:12]) == seq && l >= nlmsgHdrLen+4 {
			return int32(ne.Uint32(buf[16:20])), true
		}
		buf = buf[min(nlaAlign(l), len(buf)):]
	}
	return 0, false
}

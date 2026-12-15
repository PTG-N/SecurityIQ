package webfilter

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

// A minimal DNS message reader and writer (RFC 1035): enough to read the
// question and the answer records of a response, and to build block,
// SERVFAIL and safe-search answers. The standard library has no exported
// DNS message package.

const (
	typeA     = 1
	typeCNAME = 5
	typeAAAA  = 28
	classIN   = 1

	rcodeOK       = 0
	rcodeFormErr  = 1
	rcodeServFail = 2
	rcodeNXDomain = 3

	headerLen   = 12
	maxNameLen  = 255
	maxPointers = 32
)

var errMalformed = errors.New("malformed DNS message")

type header struct {
	id             uint16
	flags          uint16
	qd, an, ns, ar uint16
}

func readHeader(m []byte) (header, error) {
	if len(m) < headerLen {
		return header{}, errMalformed
	}
	return header{
		id: binary.BigEndian.Uint16(m), flags: binary.BigEndian.Uint16(m[2:]),
		qd: binary.BigEndian.Uint16(m[4:]), an: binary.BigEndian.Uint16(m[6:]),
		ns: binary.BigEndian.Uint16(m[8:]), ar: binary.BigEndian.Uint16(m[10:]),
	}, nil
}

func (h header) isResponse() bool { return h.flags&0x8000 != 0 }
func (h header) rcode() int       { return int(h.flags & 0xF) }

// readName reads a possibly compressed name at off. It returns the name
// (lowercase, no trailing dot; "" for the root) and the offset after the
// name in the original position. Pointer loops and over-long names fail.
func readName(m []byte, off int) (string, int, error) {
	var labels []string
	total := 0
	next := -1
	for jumps := 0; ; {
		if off >= len(m) {
			return "", 0, errMalformed
		}
		l := int(m[off])
		switch {
		case l == 0:
			if next < 0 {
				next = off + 1
			}
			return strings.ToLower(strings.Join(labels, ".")), next, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(m) {
				return "", 0, errMalformed
			}
			if jumps++; jumps > maxPointers {
				return "", 0, errMalformed
			}
			if next < 0 {
				next = off + 2
			}
			ptr := int(binary.BigEndian.Uint16(m[off:]) & 0x3FFF)
			if ptr >= off {
				return "", 0, errMalformed // forward pointers are never needed
			}
			off = ptr
		case l&0xC0 != 0:
			return "", 0, errMalformed
		default:
			if off+1+l > len(m) {
				return "", 0, errMalformed
			}
			total += l + 1
			if total > maxNameLen {
				return "", 0, errMalformed
			}
			labels = append(labels, string(m[off+1:off+1+l]))
			off += 1 + l
		}
	}
}

// question is the first question of a message.
type question struct {
	name  string
	qtype uint16
	class uint16
	end   int // offset after the question
}

func readQuestion(m []byte) (question, error) {
	h, err := readHeader(m)
	if err != nil || h.qd != 1 {
		return question{}, errMalformed
	}
	name, off, err := readName(m, headerLen)
	if err != nil || off+4 > len(m) {
		return question{}, errMalformed
	}
	return question{name: name, qtype: binary.BigEndian.Uint16(m[off:]), class: binary.BigEndian.Uint16(m[off+2:]), end: off + 4}, nil
}

// record is one resource record of the answer section.
type record struct {
	name  string
	rtype uint16
	ttl   uint32
	data  []byte // raw rdata
	cname string // for CNAME
}

// readAnswers returns the answer records of a response.
func readAnswers(m []byte) ([]record, error) {
	h, err := readHeader(m)
	if err != nil {
		return nil, err
	}
	off := headerLen
	for i := 0; i < int(h.qd); i++ {
		_, n, err := readName(m, off)
		if err != nil || n+4 > len(m) {
			return nil, errMalformed
		}
		off = n + 4
	}
	var out []record
	for i := 0; i < int(h.an); i++ {
		name, n, err := readName(m, off)
		if err != nil || n+10 > len(m) {
			return nil, errMalformed
		}
		r := record{name: name, rtype: binary.BigEndian.Uint16(m[n:]), ttl: binary.BigEndian.Uint32(m[n+4:])}
		rdlen := int(binary.BigEndian.Uint16(m[n+8:]))
		start := n + 10
		if start+rdlen > len(m) {
			return nil, errMalformed
		}
		r.data = m[start : start+rdlen]
		if r.rtype == typeCNAME {
			if r.cname, _, err = readName(m, start); err != nil {
				return nil, err
			}
		}
		out = append(out, r)
		off = start + rdlen
	}
	return out, nil
}

// writeName encodes a name without compression.
func writeName(b []byte, name string) []byte {
	if name != "" {
		for _, l := range strings.Split(name, ".") {
			b = append(b, byte(len(l)))
			b = append(b, l...)
		}
	}
	return append(b, 0)
}

// reply starts a response to query q (raw query m): the query's id, opcode
// and RD bit, QR and RA set, rcode, and the question echoed.
func reply(m []byte, q question, rcode int, answers uint16) []byte {
	out := make([]byte, 0, q.end+64)
	out = append(out, m[0], m[1])
	flags := binary.BigEndian.Uint16(m[2:])
	flags = 0x8000 | (flags & 0x7900) | 0x0080 | uint16(rcode) // QR, opcode+RD kept, RA, rcode
	out = binary.BigEndian.AppendUint16(out, flags)
	out = binary.BigEndian.AppendUint16(out, 1)
	out = binary.BigEndian.AppendUint16(out, answers)
	out = binary.BigEndian.AppendUint16(out, 0)
	out = binary.BigEndian.AppendUint16(out, 0)
	return append(out, m[headerLen:q.end]...)
}

// appendRR appends a record whose owner is the question name (pointer to
// offset 12).
func appendRR(b []byte, rtype uint16, ttl uint32, rdata []byte) []byte {
	b = append(b, 0xC0, 0x0C)
	b = binary.BigEndian.AppendUint16(b, rtype)
	b = binary.BigEndian.AppendUint16(b, classIN)
	b = binary.BigEndian.AppendUint32(b, ttl)
	b = binary.BigEndian.AppendUint16(b, uint16(len(rdata)))
	return append(b, rdata...)
}

// appendNamedRR appends a record with an explicit (uncompressed) owner.
func appendNamedRR(b []byte, owner string, rtype uint16, ttl uint32, rdata []byte) []byte {
	b = writeName(b, owner)
	b = binary.BigEndian.AppendUint16(b, rtype)
	b = binary.BigEndian.AppendUint16(b, classIN)
	b = binary.BigEndian.AppendUint32(b, ttl)
	b = binary.BigEndian.AppendUint16(b, uint16(len(rdata)))
	return append(b, rdata...)
}

// blockAnswer answers A/AAAA with the block address and any other type
// with NODATA (no error, no records).
func blockAnswer(m []byte, q question, v4, v6 netip.Addr, ttl uint32) []byte {
	switch {
	case q.qtype == typeA && q.class == classIN && v4.IsValid():
		a := v4.As4()
		return appendRR(reply(m, q, rcodeOK, 1), typeA, ttl, a[:])
	case q.qtype == typeAAAA && q.class == classIN && v6.IsValid():
		a := v6.As16()
		return appendRR(reply(m, q, rcodeOK, 1), typeAAAA, ttl, a[:])
	}
	return reply(m, q, rcodeOK, 0)
}

// errorAnswer is a bare response with rcode.
func errorAnswer(m []byte, q question, rcode int) []byte { return reply(m, q, rcode, 0) }

// formErr answers a query we cannot parse, when at least the id is there.
func formErr(m []byte) []byte {
	if len(m) < headerLen {
		return nil
	}
	out := make([]byte, headerLen)
	copy(out, m[:2])
	binary.BigEndian.PutUint16(out[2:], 0x8000|0x0080|rcodeFormErr)
	return out
}

// buildQuery makes a recursive query for name and qtype.
func buildQuery(id uint16, name string, qtype uint16) []byte {
	b := make([]byte, 0, 64)
	b = binary.BigEndian.AppendUint16(b, id)
	b = binary.BigEndian.AppendUint16(b, 0x0100) // RD
	b = binary.BigEndian.AppendUint16(b, 1)
	b = append(b, 0, 0, 0, 0, 0, 0)
	b = writeName(b, name)
	b = binary.BigEndian.AppendUint16(b, qtype)
	return binary.BigEndian.AppendUint16(b, classIN)
}

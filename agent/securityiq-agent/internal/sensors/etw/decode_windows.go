//go:build windows

package etw

import (
	"encoding/binary"
	"net/netip"
	"syscall"
	"unsafe"
)

// TDH in/out types used by decodeValue.
const (
	inUnicodeString = 1
	inAnsiString    = 2
	inInt8          = 3
	inUInt8         = 4
	inInt16         = 5
	inUInt16        = 6
	inInt32         = 7
	inUInt32        = 8
	inInt64         = 9
	inUInt64        = 10
	inBoolean       = 13
	inBinary        = 14
	inGUID          = 15
	inPointer       = 16
	inFileTime      = 17
	inSID           = 19
	inHexInt32      = 20
	inHexInt64      = 21

	outPort = 22
	outIPv4 = 23
	outIPv6 = 24
)

// decodeValue converts one property's bytes. b is scratch memory: every
// returned value is a copy.
func decodeValue(in, out uint16, b []byte, ptrSize int) interface{} {
	le := binary.LittleEndian
	switch in {
	case inUnicodeString:
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = le.Uint16(b[2*i:])
		}
		return syscall.UTF16ToString(u)
	case inAnsiString:
		for i, c := range b {
			if c == 0 {
				return string(b[:i])
			}
		}
		return string(b)
	case inInt8:
		if len(b) >= 1 {
			return int64(int8(b[0]))
		}
	case inUInt8:
		if len(b) >= 1 {
			return uint64(b[0])
		}
	case inInt16:
		if len(b) >= 2 {
			return int64(int16(le.Uint16(b)))
		}
	case inUInt16:
		if len(b) >= 2 {
			if out == outPort {
				return int(b[0])<<8 | int(b[1]) // network byte order
			}
			return uint64(le.Uint16(b))
		}
	case inInt32:
		if len(b) >= 4 {
			return int64(int32(le.Uint32(b)))
		}
	case inUInt32, inHexInt32:
		if len(b) >= 4 {
			if out == outIPv4 {
				return netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3]})
			}
			return uint64(le.Uint32(b))
		}
	case inInt64:
		if len(b) >= 8 {
			return int64(le.Uint64(b))
		}
	case inUInt64, inHexInt64:
		if len(b) >= 8 {
			return le.Uint64(b)
		}
	case inBoolean:
		if len(b) >= 4 {
			return le.Uint32(b) != 0
		}
	case inPointer:
		if ptrSize == 4 && len(b) >= 4 {
			return uint64(le.Uint32(b))
		}
		if len(b) >= 8 {
			return le.Uint64(b)
		}
	case inFileTime:
		if len(b) >= 8 {
			return filetimeToTime(int64(le.Uint64(b)))
		}
	case inGUID:
		if len(b) >= 16 {
			g := GUID{Data1: le.Uint32(b), Data2: le.Uint16(b[4:]), Data3: le.Uint16(b[6:])}
			copy(g.Data4[:], b[8:16])
			return g.String()
		}
	case inSID:
		if len(b) >= 8 {
			c := append([]byte(nil), b...)
			if str, err := (*syscall.SID)(unsafe.Pointer(&c[0])).String(); err == nil {
				return str
			}
		}
	case inBinary:
		if out == outIPv6 && len(b) == 16 {
			var a [16]byte
			copy(a[:], b)
			return netip.AddrFrom16(a)
		}
		if out == outIPv4 && len(b) == 4 {
			return netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3]})
		}
	}
	return append([]byte(nil), b...)
}

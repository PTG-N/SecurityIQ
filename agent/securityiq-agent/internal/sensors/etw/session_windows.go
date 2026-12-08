//go:build windows && (amd64 || arm64)

package etw

// ETW real-time consumer on raw syscalls.
//
// 64-bit only: TRACEHANDLE and keyword masks are 64-bit values passed in
// single uintptr arguments, which is only correct where uintptr is 64-bit.
// session_other_windows.go makes NewSession fail on 386 so the sensor falls
// back to Toolhelp polling there.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// Provider is one ETW provider to enable in a session.
type Provider struct {
	Name     string
	GUID     GUID
	Level    uint8
	Keywords uint64
	// EventIDs filters at the source (EVENT_FILTER_TYPE_EVENT_ID, Windows
	// 8.1+) and again in the callback. Empty means every event.
	EventIDs []uint16
	// Required providers fail NewSession when they cannot be enabled;
	// optional ones are reported by Session.ProviderErrors.
	Required bool
}

// Record is one decoded event. Props holds the top-level properties by
// name: strings, unsigned/signed integers, bool, time.Time, netip.Addr
// (IPv4/IPv6 out-types), int ports (Port out-type, converted from network
// order), GUID strings, SID strings and []byte for binary.
type Record struct {
	Provider GUID
	EventID  uint16
	Version  uint8
	Opcode   uint8
	PID      uint32
	TID      uint32
	Time     time.Time
	Props    map[string]interface{}
}

// Session is one real-time ETW trace session and its consumer.
type Session struct {
	name     string
	name16   []uint16
	handle   uint64
	props    []uint64 // EVENT_TRACE_PROPERTIES + name, 8-byte aligned
	trace    uint64
	id       uintptr
	handler  func(*Record)
	wanted   map[GUID]map[uint16]bool
	buf      []byte // TDH scratch; only used on the ProcessTrace thread
	val      []byte
	lost     atomic.Uint64
	decodeEr atomic.Uint64
	provErrs map[string]error
	stopOnce sync.Once
}

var (
	callbackOnce sync.Once
	callbackPtr  uintptr
	sessionsMu   sync.RWMutex
	sessions     = map[uintptr]*Session{}
	nextSession  uintptr
)

const invalidTraceHandle = ^uint64(0)

// NewSession creates (or takes over a stale) real-time session called name
// and enables the providers. It needs administrator rights (or membership
// of Performance Log Users). handler runs on the consumer thread and must
// return quickly: hand the Record to a channel.
func NewSession(name string, providers []Provider, handler func(*Record)) (*Session, error) {
	if handler == nil {
		return nil, errors.New("nil handler")
	}
	if err := procStartTraceW.Find(); err != nil {
		return nil, err
	}
	if err := procTdhGetEventInfo.Find(); err != nil {
		return nil, fmt.Errorf("tdh.dll unavailable: %w", err)
	}
	n16, err := syscall.UTF16FromString(name)
	if err != nil {
		return nil, err
	}
	s := &Session{name: name, name16: n16, handler: handler,
		wanted: map[GUID]map[uint16]bool{}, buf: make([]byte, 8192), val: make([]byte, 512),
		provErrs: map[string]error{}}
	if err := s.start(); err != nil {
		return nil, err
	}
	for _, p := range providers {
		if len(p.EventIDs) > 0 {
			ids := map[uint16]bool{}
			for _, id := range p.EventIDs {
				ids[id] = true
			}
			s.wanted[p.GUID] = ids
		} else {
			s.wanted[p.GUID] = nil
		}
		if err := s.enable(p); err != nil {
			if p.Required {
				s.stop()
				return nil, fmt.Errorf("enable %s: %w", p.Name, err)
			}
			s.provErrs[p.Name] = err
		}
	}
	sessionsMu.Lock()
	nextSession++
	s.id = nextSession
	sessions[s.id] = s
	sessionsMu.Unlock()
	return s, nil
}

func (s *Session) propsPtr() *eventTraceProperties {
	return (*eventTraceProperties)(unsafe.Pointer(&s.props[0]))
}

func (s *Session) resetProps() {
	base := int(unsafe.Sizeof(eventTraceProperties{}))
	size := base + 2*len(s.name16)
	s.props = make([]uint64, (size+7)/8)
	p := s.propsPtr()
	p.Wnode.BufferSize = uint32(len(s.props) * 8)
	p.Wnode.Flags = wnodeFlagTracedGUID
	p.Wnode.ClientContext = 1 // QPC clock; consumers still receive FILETIME stamps
	p.LogFileMode = eventTraceRealTimeMode
	p.BufferSize = 64 // KB
	p.MinimumBuffers = 4
	p.MaximumBuffers = 32
	p.FlushTimer = 1 // seconds
	p.LoggerNameOffset = uint32(base)
}

func (s *Session) start() error {
	for attempt := 0; attempt < 2; attempt++ {
		s.resetProps()
		r, _, _ := procStartTraceW.Call(
			uintptr(unsafe.Pointer(&s.handle)),
			uintptr(unsafe.Pointer(&s.name16[0])),
			uintptr(unsafe.Pointer(&s.props[0])))
		switch r {
		case errorSuccess:
			return nil
		case errorAlreadyExists:
			// A session left behind by a crashed agent: stop it and retry.
			s.resetProps()
			procControlTraceW.Call(0, uintptr(unsafe.Pointer(&s.name16[0])),
				uintptr(unsafe.Pointer(&s.props[0])), eventTraceControlStop)
			continue
		default:
			return fmt.Errorf("StartTrace %s: %w", s.name, syscall.Errno(r))
		}
	}
	return fmt.Errorf("StartTrace %s: session still exists after stopping it", s.name)
}

func (s *Session) enable(p Provider) error {
	guid := p.GUID
	call := func(params *enableTraceParameters) uintptr {
		r, _, _ := procEnableTraceEx2.Call(
			uintptr(s.handle),
			uintptr(unsafe.Pointer(&guid)),
			eventControlEnableProv,
			uintptr(p.Level),
			uintptr(p.Keywords),
			0, // MatchAllKeyword
			0, // Timeout: asynchronous
			uintptr(unsafe.Pointer(params)))
		return r
	}
	if len(p.EventIDs) > 0 {
		// EVENT_FILTER_EVENT_ID: FilterIn, Reserved, Count, Events[Count].
		filter := make([]byte, 4+2*len(p.EventIDs))
		filter[0] = 1
		binary.LittleEndian.PutUint16(filter[2:], uint16(len(p.EventIDs)))
		for i, id := range p.EventIDs {
			binary.LittleEndian.PutUint16(filter[4+2*i:], id)
		}
		desc := eventFilterDescriptor{Ptr: uint64(uintptr(unsafe.Pointer(&filter[0]))), Size: uint32(len(filter)), Type: eventFilterTypeEventID}
		params := enableTraceParameters{Version: enableTraceParamsVersion2, EnableFilterDesc: &desc, FilterDescCount: 1}
		r := call(&params)
		runtime.KeepAlive(filter)
		if r == errorSuccess {
			return nil
		}
		// Older builds reject the filter: fall through to unfiltered (the
		// callback still drops unwanted IDs).
	}
	params := enableTraceParameters{Version: enableTraceParamsVersion2}
	if r := call(&params); r != errorSuccess {
		return syscall.Errno(r)
	}
	return nil
}

// ProviderErrors lists optional providers that could not be enabled.
func (s *Session) ProviderErrors() map[string]error { return s.provErrs }

// Lost counts events dropped by the handler or that failed to decode.
func (s *Session) Lost() uint64 { return s.lost.Load() + s.decodeEr.Load() }

// KernelLost reports buffers ETW itself dropped (consumer too slow).
func (s *Session) KernelLost() uint32 { return s.propsPtr().EventsLost }

// MarkLost counts an event the handler had to drop.
func (s *Session) MarkLost() { s.lost.Add(1) }

// Process consumes events until Close is called. It blocks; run it on its
// own goroutine. It returns nil after Close.
func (s *Session) Process() error {
	callbackOnce.Do(func() { callbackPtr = syscall.NewCallback(eventRecordCallback) })
	defer func() {
		sessionsMu.Lock()
		delete(sessions, s.id)
		sessionsMu.Unlock()
	}()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	lf := eventTraceLogfile{
		LoggerName:          &s.name16[0],
		ProcessTraceMode:    processTraceModeRealTime | processTraceModeEventRec,
		EventRecordCallback: callbackPtr,
		Context:             s.id,
	}
	h, _, callErr := procOpenTraceW.Call(uintptr(unsafe.Pointer(&lf)))
	if uint64(h) == invalidTraceHandle {
		return fmt.Errorf("OpenTrace %s: %v", s.name, callErr)
	}
	s.trace = uint64(h)
	handle := uint64(h)
	r, _, _ := procProcessTrace.Call(uintptr(unsafe.Pointer(&handle)), 1, 0, 0)
	procCloseTrace.Call(uintptr(handle))
	if r != errorSuccess && r != errorCancelled {
		return fmt.Errorf("ProcessTrace %s: %w", s.name, syscall.Errno(r))
	}
	return nil
}

// Close stops the session; Process then returns.
func (s *Session) Close() error {
	var err error
	s.stopOnce.Do(func() { err = s.stop() })
	return err
}

func (s *Session) stop() error {
	s.resetProps()
	r, _, _ := procControlTraceW.Call(uintptr(s.handle), 0,
		uintptr(unsafe.Pointer(&s.props[0])), eventTraceControlStop)
	if r != errorSuccess {
		return fmt.Errorf("ControlTrace stop %s: %w", s.name, syscall.Errno(r))
	}
	return nil
}

// eventRecordCallback is the PEVENT_RECORD_CALLBACK. It must never panic
// back into ETW, so it recovers.
func eventRecordCallback(rec *eventRecord) uintptr {
	defer func() { _ = recover() }()
	sessionsMu.RLock()
	s := sessions[rec.UserContext]
	sessionsMu.RUnlock()
	if s == nil {
		return 0
	}
	h := &rec.EventHeader
	if ids, ok := s.wanted[h.ProviderID]; !ok {
		return 0
	} else if ids != nil && !ids[h.EventDescriptor.ID] {
		return 0
	}
	props, err := s.decode(rec)
	if err != nil {
		s.decodeEr.Add(1)
		return 0
	}
	s.handler(&Record{
		Provider: h.ProviderID, EventID: h.EventDescriptor.ID, Version: h.EventDescriptor.Version,
		Opcode: h.EventDescriptor.Opcode, PID: h.ProcessID, TID: h.ThreadID,
		Time: filetimeToTime(h.TimeStamp), Props: props,
	})
	return 0
}

// decode reads every top-level scalar property through TDH.
func (s *Session) decode(rec *eventRecord) (map[string]interface{}, error) {
	size := uint32(len(s.buf))
	for {
		r, _, _ := procTdhGetEventInfo.Call(uintptr(unsafe.Pointer(rec)), 0, 0,
			uintptr(ptrTo(s.buf)), uintptr(unsafe.Pointer(&size)))
		if r == errorInsufficientBuffer && int(size) > len(s.buf) && size < 1<<20 {
			s.buf = make([]byte, size)
			continue
		}
		if r != errorSuccess {
			return nil, syscall.Errno(r)
		}
		break
	}
	info := (*traceEventInfo)(ptrTo(s.buf))
	base := int(unsafe.Sizeof(traceEventInfo{}))
	epSize := int(unsafe.Sizeof(eventPropertyInfo{}))
	ptrSize := 8
	if rec.EventHeader.Flags&eventHeaderFlag32BitHdr != 0 {
		ptrSize = 4
	}
	props := make(map[string]interface{}, info.TopLevelPropertyCount)
	for i := 0; i < int(info.TopLevelPropertyCount); i++ {
		off := base + i*epSize
		if off+epSize > len(s.buf) {
			break
		}
		ep := (*eventPropertyInfo)(unsafe.Pointer(&s.buf[off]))
		if ep.Flags&(propertyStruct|propertyParamCount) != 0 || ep.Count > 1 {
			continue // structs and arrays are not needed by any mapped event
		}
		if int(ep.NameOffset) >= len(s.buf) {
			continue
		}
		name := utf16At(s.buf, ep.NameOffset)
		desc := propertyDataDescriptor{
			PropertyName: uint64(uintptr(unsafe.Pointer(&s.buf[ep.NameOffset]))),
			ArrayIndex:   0xFFFFFFFF,
		}
		var psize uint32
		r, _, _ := procTdhGetPropSize.Call(uintptr(unsafe.Pointer(rec)), 0, 0, 1,
			uintptr(unsafe.Pointer(&desc)), uintptr(unsafe.Pointer(&psize)))
		if r != errorSuccess || psize == 0 || psize > 1<<16 {
			continue
		}
		if int(psize) > len(s.val) {
			s.val = make([]byte, psize)
		}
		v := s.val[:psize]
		r, _, _ = procTdhGetProperty.Call(uintptr(unsafe.Pointer(rec)), 0, 0, 1,
			uintptr(unsafe.Pointer(&desc)), uintptr(psize), uintptr(ptrTo(v)))
		if r != errorSuccess {
			continue
		}
		props[name] = decodeValue(ep.InType, ep.OutType, v, ptrSize)
	}
	runtime.KeepAlive(s.buf)
	return props, nil
}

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

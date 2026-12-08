//go:build windows

package etw

import (
	"fmt"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Raw bindings, standard library only. kernel32, ntdll and advapi32 are
// KnownDLLs, which Windows always maps from System32. tdh.dll is not, so it
// is loaded by absolute path from the system directory: a DLL planted next
// to the agent executable is never picked up.
var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	ntdll    = syscall.NewLazyDLL("ntdll.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	tdh      = syscall.NewLazyDLL(systemDirectory() + `\tdh.dll`)

	procStartTraceW     = advapi32.NewProc("StartTraceW")
	procControlTraceW   = advapi32.NewProc("ControlTraceW")
	procEnableTraceEx2  = advapi32.NewProc("EnableTraceEx2")
	procOpenTraceW      = advapi32.NewProc("OpenTraceW")
	procProcessTrace    = advapi32.NewProc("ProcessTrace")
	procCloseTrace      = advapi32.NewProc("CloseTrace")
	procTdhGetEventInfo = tdh.NewProc("TdhGetEventInformation")
	procTdhGetPropSize  = tdh.NewProc("TdhGetPropertySize")
	procTdhGetProperty  = tdh.NewProc("TdhGetProperty")

	procQueryFullProcessImageNameW = kernel32.NewProc("QueryFullProcessImageNameW")
	procQueryDosDeviceW            = kernel32.NewProc("QueryDosDeviceW")
	procNtQueryInformationProcess  = ntdll.NewProc("NtQueryInformationProcess")
)

// Win32 constants used here.
const (
	errorSuccess            = 0
	errorAlreadyExists      = 183
	errorInsufficientBuffer = 122
	errorMoreData           = 234
	errorNotSupported       = 50
	errorCancelled          = 1223

	wnodeFlagTracedGUID       = 0x00020000
	eventTraceRealTimeMode    = 0x00000100
	eventTraceControlStop     = 1
	processTraceModeRealTime  = 0x00000100
	processTraceModeEventRec  = 0x10000000
	eventControlEnableProv    = 1
	enableTraceParamsVersion2 = 2
	eventFilterTypeEventID    = 0x80000200
	eventHeaderFlag32BitHdr   = 0x0020

	processQueryLimitedInformation = 0x1000
	processTerminate               = 0x0001

	propertyStruct     = 0x1
	propertyParamLen   = 0x2
	propertyParamCount = 0x4
)

// systemDirectory returns e.g. C:\Windows\System32.
func systemDirectory() string {
	var buf [syscall.MAX_PATH]uint16
	n, _, _ := syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW").Call(
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || int(n) >= len(buf) {
		return `C:\Windows\System32`
	}
	return syscall.UTF16ToString(buf[:n])
}

// GUID is a Windows GUID.
type GUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

// MustGUID parses "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}".
func MustGUID(s string) GUID {
	g, err := ParseGUID(s)
	if err != nil {
		panic(err)
	}
	return g
}

// ParseGUID parses a GUID with or without braces.
func ParseGUID(s string) (GUID, error) {
	s = strings.Trim(s, "{}")
	p := strings.Split(s, "-")
	if len(p) != 5 || len(p[0]) != 8 || len(p[1]) != 4 || len(p[2]) != 4 || len(p[3]) != 4 || len(p[4]) != 12 {
		return GUID{}, fmt.Errorf("bad GUID %q", s)
	}
	var g GUID
	d1, err1 := strconv.ParseUint(p[0], 16, 32)
	d2, err2 := strconv.ParseUint(p[1], 16, 16)
	d3, err3 := strconv.ParseUint(p[2], 16, 16)
	if err1 != nil || err2 != nil || err3 != nil {
		return GUID{}, fmt.Errorf("bad GUID %q", s)
	}
	g.Data1, g.Data2, g.Data3 = uint32(d1), uint16(d2), uint16(d3)
	rest := p[3] + p[4]
	for i := 0; i < 8; i++ {
		b, err := strconv.ParseUint(rest[2*i:2*i+2], 16, 8)
		if err != nil {
			return GUID{}, fmt.Errorf("bad GUID %q", s)
		}
		g.Data4[i] = byte(b)
	}
	return g, nil
}

func (g GUID) String() string {
	return fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g.Data1, g.Data2, g.Data3,
		g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3], g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7])
}

// wnodeHeader is WNODE_HEADER (48 bytes).
type wnodeHeader struct {
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	Guid              GUID
	ClientContext     uint32
	Flags             uint32
}

// eventTraceProperties is EVENT_TRACE_PROPERTIES (120 bytes on 64-bit).
type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

// eventTraceHeader is EVENT_TRACE_HEADER (48 bytes).
type eventTraceHeader struct {
	Size          uint16
	FieldTypeFlag uint16
	Version       uint32
	ThreadID      uint32
	ProcessID     uint32
	TimeStamp     int64
	Guid          GUID
	ProcessorTime uint64
}

// eventTrace is EVENT_TRACE (88 bytes on 64-bit).
type eventTrace struct {
	Header           eventTraceHeader
	InstanceID       uint32
	ParentInstanceID uint32
	ParentGuid       GUID
	MofData          uintptr
	MofLength        uint32
	ClientContext    uint32
}

// traceLogfileHeader is TRACE_LOGFILE_HEADER (280 bytes on 64-bit).
type traceLogfileHeader struct {
	BufferSize         uint32
	Version            uint32
	ProviderVersion    uint32
	NumberOfProcessors uint32
	EndTime            int64
	TimerResolution    uint32
	MaximumFileSize    uint32
	LogFileMode        uint32
	BuffersWritten     uint32
	LogInstanceGuid    GUID
	LoggerName         uintptr
	LogFileName        uintptr
	TimeZone           [172]byte // TIME_ZONE_INFORMATION
	BootTime           int64
	PerfFreq           int64
	StartTime          int64
	ReservedFlags      uint32
	BuffersLost        uint32
}

// eventTraceLogfile is EVENT_TRACE_LOGFILEW (448 bytes on 64-bit).
type eventTraceLogfile struct {
	LogFileName         *uint16
	LoggerName          *uint16
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32
	CurrentEvent        eventTrace
	LogfileHeader       traceLogfileHeader
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	Context             uintptr
}

// eventDescriptor is EVENT_DESCRIPTOR (16 bytes).
type eventDescriptor struct {
	ID      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

// eventHeader is EVENT_HEADER (80 bytes).
type eventHeader struct {
	Size            uint16
	HeaderType      uint16
	Flags           uint16
	EventProperty   uint16
	ThreadID        uint32
	ProcessID       uint32
	TimeStamp       int64
	ProviderID      GUID
	EventDescriptor eventDescriptor
	ProcessorTime   uint64
	ActivityID      GUID
}

// eventRecord is EVENT_RECORD (112 bytes on 64-bit).
type eventRecord struct {
	EventHeader       eventHeader
	BufferContext     uint32
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          uintptr
	UserContext       uintptr
}

// traceEventInfo is the fixed part of TRACE_EVENT_INFO (112 bytes); the
// EVENT_PROPERTY_INFO array follows it.
type traceEventInfo struct {
	ProviderGuid          GUID
	EventGuid             GUID
	EventDescriptor       eventDescriptor
	DecodingSource        uint32
	ProviderNameOffset    uint32
	LevelNameOffset       uint32
	ChannelNameOffset     uint32
	KeywordsNameOffset    uint32
	TaskNameOffset        uint32
	OpcodeNameOffset      uint32
	EventMessageOffset    uint32
	ProviderMessageOffset uint32
	BinaryXMLOffset       uint32
	BinaryXMLSize         uint32
	EventNameOffset       uint32
	EventAttributesOffset uint32
	PropertyCount         uint32
	TopLevelPropertyCount uint32
	Flags                 uint32
}

// eventPropertyInfo is EVENT_PROPERTY_INFO (24 bytes).
type eventPropertyInfo struct {
	Flags         uint32
	NameOffset    uint32
	InType        uint16
	OutType       uint16
	MapNameOffset uint32
	Count         uint16
	Length        uint16
	Reserved      uint32
}

// propertyDataDescriptor is PROPERTY_DATA_DESCRIPTOR (16 bytes).
type propertyDataDescriptor struct {
	PropertyName uint64
	ArrayIndex   uint32
	Reserved     uint32
}

// enableTraceParameters is ENABLE_TRACE_PARAMETERS (48 bytes on 64-bit).
type enableTraceParameters struct {
	Version          uint32
	EnableProperty   uint32
	ControlFlags     uint32
	SourceID         GUID
	EnableFilterDesc *eventFilterDescriptor
	FilterDescCount  uint32
}

// eventFilterDescriptor is EVENT_FILTER_DESCRIPTOR (16 bytes).
type eventFilterDescriptor struct {
	Ptr  uint64
	Size uint32
	Type uint32
}

// filetimeToTime converts 100 ns intervals since 1601 to time.Time.
func filetimeToTime(ft int64) time.Time {
	if ft <= 0 {
		return time.Time{}
	}
	const epochDiff = 116444736000000000 // 1601→1970 in 100 ns
	return time.Unix(0, (ft-epochDiff)*100).UTC()
}

// utf16At decodes a NUL-terminated UTF-16 string at b[off:].
func utf16At(b []byte, off uint32) string {
	if off == 0 || int(off) >= len(b) {
		return ""
	}
	var u []uint16
	for i := int(off); i+1 < len(b); i += 2 {
		c := uint16(b[i]) | uint16(b[i+1])<<8
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return syscall.UTF16ToString(u)
}

// ptrTo returns an unsafe pointer to b[0] (b must be non-empty).
func ptrTo(b []byte) unsafe.Pointer { return unsafe.Pointer(&b[0]) }

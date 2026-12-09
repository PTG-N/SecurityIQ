//go:build windows

package etw

// Manifest-based kernel providers consumed in a normal (non-"NT Kernel
// Logger") real-time session. GUIDs, keywords and event IDs are from the
// providers' manifests (`logman query providers <name>` lists them).
var (
	KernelProcessGUID  = MustGUID("{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}") // Microsoft-Windows-Kernel-Process
	KernelNetworkGUID  = MustGUID("{7DD42A49-5329-4832-8DFD-43D979153A88}") // Microsoft-Windows-Kernel-Network
	KernelFileGUID     = MustGUID("{EDD08927-9CC4-4E65-B970-C2560FB5C289}") // Microsoft-Windows-Kernel-File
	KernelRegistryGUID = MustGUID("{70EB4F03-C1DE-4F73-A051-33D13D5413BD}") // Microsoft-Windows-Kernel-Registry
	DNSClientGUID      = MustGUID("{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}") // Microsoft-Windows-DNS-Client
)

// Microsoft-Windows-Kernel-Process.
const (
	KeywordProcess = 0x10 // WINEVENT_KEYWORD_PROCESS
	KeywordImage   = 0x40 // WINEVENT_KEYWORD_IMAGE

	EvProcessStart = 1 // ProcessID, CreateTime, ParentProcessID, SessionID, ImageName (NT path)
	EvProcessStop  = 2 // ProcessID, CreateTime, ExitTime, ExitCode, ImageName (15-char ANSI)
	EvImageLoad    = 5 // ImageBase, ImageSize, ProcessID, ImageName (NT path)
)

// Microsoft-Windows-Kernel-Network. Fields: PID, size, daddr, saddr,
// dport, sport (ports in network byte order, out-type Port).
const (
	KeywordIPv4 = 0x10
	KeywordIPv6 = 0x20

	EvTCPConnectV4 = 12
	EvTCPAcceptV4  = 15
	EvTCPConnectV6 = 28
	EvTCPAcceptV6  = 31
)

// Microsoft-Windows-Kernel-File. Keywords (manifest names):
// KERNEL_FILE_KEYWORD_FILENAME 0x10, _WRITE 0x200, _DELETE_PATH 0x400,
// _RENAME_SETLINK_PATH 0x800, _CREATE_NEW_FILE 0x1000.
//
// Fields relied on (from the provider manifest; verify on a new build with
// `logman query providers Microsoft-Windows-Kernel-File` and the opt-in
// live test TestETWFileRegistryLive):
//
//	10 NameCreate     FileKey, FileName
//	11 NameDelete     FileKey, FileName
//	16 Write          ByteOffset, Irp, FileObject, FileKey, IssuingThreadId, IOSize, IOFlags, ExtraFlags
//	26 DeletePath     Irp, FileObject, FileKey, ExtraInformation, InfoClass, FilePath
//	27 RenamePath     Irp, FileObject, FileKey, ExtraInformation, InfoClass, FilePath (the NEW name)
//	30 CreateNewFile  Irp, FileObject, IssuingThreadId, CreateOptions, CreateAttributes, ShareAccess, FileName
//
// The old name of a rename and the path of a write come from FileKey →
// name tracking of NameCreate/NameDelete (telemetry/trackers.go). If a
// field is absent on some build the event degrades gracefully: a rename
// without a resolvable FileKey has no old path; a write without one is
// not reported.
const (
	KeywordFileName       = 0x10
	KeywordFileWrite      = 0x200
	KeywordFileDeletePath = 0x400
	KeywordFileRenamePath = 0x800
	KeywordFileCreateNew  = 0x1000

	EvFileNameCreate    = 10
	EvFileNameDelete    = 11
	EvFileWrite         = 16
	EvFileDeletePath    = 26
	EvFileRenamePath    = 27
	EvFileCreateNewFile = 30
)

// Microsoft-Windows-Kernel-Registry. The provider is enabled with
// MatchAnyKeyword = 0 (every keyword) and narrowed to exactly the event IDs
// below by the session's event-ID filter, so no keyword bit has to be
// guessed. Fields relied on:
//
//	1 CreateKey, 2 OpenKey  BaseObject, KeyObject, Status, Disposition, BaseName, RelativeName
//	3 DeleteKey             KeyObject, Status, KeyName
//	5 SetValueKey           KeyObject, Status, Type, DataSize, KeyName, ValueName, ...
//	6 DeleteValueKey        KeyObject, Status, KeyName, ValueName
//	13 CloseKey             KeyObject, Status, KeyName
//
// KeyName on 3/5/6 is often empty or relative; the full path comes from
// KeyObject → name tracking of 1/2/13 (telemetry/trackers.go). A key opened
// before the session started keeps its relative name (raw_event.
// key_resolved = false). The classic kernel logger's KCB rundown events
// are not available to a private manifest-provider session.
const (
	KeywordRegistry = 0 // all; see above

	EvRegCreateKey      = 1
	EvRegOpenKey        = 2
	EvRegDeleteKey      = 3
	EvRegSetValueKey    = 5
	EvRegDeleteValueKey = 6
	EvRegCloseKey       = 13
)

// Microsoft-Windows-DNS-Client: query completed (QueryName, QueryType,
// QueryStatus, QueryResults).
const EvDNSQueryCompleted = 3008

// Trace levels.
const (
	LevelInformation = 4
	LevelVerbose     = 5
)

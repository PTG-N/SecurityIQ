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

// Microsoft-Windows-Kernel-File.
//
// TODO(windows-vm): confirm field names per build. CreateNewFile carries
// FileName; DeletePath and RenamePath carry FilePath (RenamePath's FilePath
// is the new name on the builds checked so far; the old name needs FileKey
// correlation with an earlier Create event, which is not implemented).
const (
	KeywordFileDeletePath = 0x400
	KeywordFileRenamePath = 0x800
	KeywordFileCreateNew  = 0x1000

	EvFileDeletePath    = 26
	EvFileRenamePath    = 27
	EvFileCreateNewFile = 30
)

// Microsoft-Windows-Kernel-Registry. Keyword mask as used by common open
// source consumers (create, delete, set-value, delete-value keys).
//
// TODO(windows-vm): KeyName is often empty or relative to a KeyObject
// handle opened earlier; full key paths need KeyObject→name tracking from
// CreateKey/OpenKey events, which is not implemented (high volume). Events
// fall back to RelativeName.
const (
	KeywordRegistry = 0x7720

	EvRegCreateKey      = 1
	EvRegDeleteKey      = 3
	EvRegSetValueKey    = 5
	EvRegDeleteValueKey = 6
)

// Microsoft-Windows-DNS-Client: query completed (QueryName, QueryType,
// QueryStatus, QueryResults).
const EvDNSQueryCompleted = 3008

// Trace levels.
const (
	LevelInformation = 4
	LevelVerbose     = 5
)

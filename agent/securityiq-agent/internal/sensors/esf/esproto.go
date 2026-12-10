package esf

// ES helper wire protocol, version 1.
//
// The Endpoint Security (ES) client is not this Go program. It is a small,
// separately signed system extension (the "helper", reference source in
// docs/agent/proposals/macos-es-helper/) that holds the ES entitlement,
// subscribes to ES events and streams them to the agent over a local Unix
// socket. This file is the agent's side of that stream: the frame format,
// the message types and a strict decoder. Design and rationale:
// docs/agent/proposals/macos-endpoint-security.md.
//
// Frame (all integers little-endian; both Mac architectures are):
//
//	offset size field
//	0      4    magic   "SQES"
//	4      1    version 1
//	5      1    kind    (Kind)
//	6      2    flags   must be 0 in version 1
//	8      4    length  payload bytes, at most MaxPayload
//	12     n    payload
//
// Payload: a sequence of fields, each {tag u8, len u16, value}. Tags appear
// in strictly increasing order (so no duplicates), every tag must be allowed
// for the message's kind and event, and every required tag must be present.
// Unknown tags, reserved flag bits, out-of-range enums, empty optional
// strings and trailing bytes are all errors: a new field means a new
// protocol version, never a silent extension.
//
// The encoding is canonical: for any frame that DecodeFrame accepts,
// EncodeFrame of the result gives back the same bytes. The fuzz test checks
// that property.
//
// Validation rejects malformed frames (helper bugs, a corrupt stream), not
// unusual content. Anything macOS allows in a file name (newlines, invalid
// UTF-8 on a non-APFS volume) is accepted, so an attacker cannot hide a file
// or a program from the agent by giving it an odd name. The only content
// rules are NUL bytes (impossible in a real path) and lengths.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// Protocol constants.
const (
	ProtoMagic   = "SQES"
	ProtoVersion = 1
	HeaderSize   = 12
	// MaxFrame bounds one frame, header included. The helper truncates
	// argument lists to fit and sets ProcArgsTruncated.
	MaxFrame   = 64 << 10
	MaxPayload = MaxFrame - HeaderSize
	// MaxPathLen is MAXPATHLEN on macOS.
	MaxPathLen = 1024
	// MaxArgs bounds the argument count of one exec.
	MaxArgs = 1024
	// MaxNameLen bounds user names, signing identifiers and similar strings.
	MaxNameLen = 255
	// MaxAuthWindow bounds deadline minus time on an AUTH request. ES
	// deadlines are seconds to a minute; anything longer is a broken clock
	// conversion in the helper.
	MaxAuthWindow = 10 * 60 * 1e9
)

// Valid message times: 2020-01-01 to 2200-01-01, Unix nanoseconds.
const (
	minTimeNS int64 = 1577836800 * 1e9
	maxTimeNS int64 = 7258118400 * 1e9
)

// Kind is the message kind in the frame header.
type Kind uint8

// Helper to agent: Hello, Notify, AuthExec, Status.
// Agent to helper: Verdict, ClearCache, Mode.
const (
	KindHello      Kind = 1
	KindNotify     Kind = 2
	KindAuthExec   Kind = 3
	KindStatus     Kind = 4
	KindVerdict    Kind = 16
	KindClearCache Kind = 17
	KindMode       Kind = 18
)

// Direction says who sent a frame. A decoder refuses kinds that the other
// side may not send.
type Direction uint8

const (
	FromHelper Direction = 1
	FromAgent  Direction = 2
)

func (k Kind) direction() (Direction, bool) {
	switch k {
	case KindHello, KindNotify, KindAuthExec, KindStatus:
		return FromHelper, true
	case KindVerdict, KindClearCache, KindMode:
		return FromAgent, true
	}
	return 0, false
}

// ESEvent is our own, fixed numbering of the ES events the helper forwards.
// It does not reuse Apple's es_event_type_t values, which are an
// implementation detail of the helper and grow with every macOS release.
type ESEvent uint16

const (
	EvExec          ESEvent = 1  // ES_EVENT_TYPE_NOTIFY_EXEC / AUTH_EXEC
	EvExit          ESEvent = 2  // NOTIFY_EXIT
	EvCreate        ESEvent = 3  // NOTIFY_CREATE
	EvWrite         ESEvent = 4  // NOTIFY_CLOSE with modified=true (see design doc)
	EvRename        ESEvent = 5  // NOTIFY_RENAME
	EvUnlink        ESEvent = 6  // NOTIFY_UNLINK
	EvMount         ESEvent = 7  // NOTIFY_MOUNT
	EvSessionLogin  ESEvent = 8  // NOTIFY_LW_SESSION_LOGIN (macOS 13+)
	EvSessionLogout ESEvent = 9  // NOTIFY_LW_SESSION_LOGOUT
	EvSessionLock   ESEvent = 10 // NOTIFY_LW_SESSION_LOCK
	EvSessionUnlock ESEvent = 11 // NOTIFY_LW_SESSION_UNLOCK
	EvAuthenticate  ESEvent = 12 // NOTIFY_AUTHENTICATION (macOS 13+)
	EvSSHLogin      ESEvent = 13 // NOTIFY_OPENSSH_LOGIN (macOS 13+)
	EvSSHLogout     ESEvent = 14 // NOTIFY_OPENSSH_LOGOUT
	evMax           ESEvent = 14
)

var esEventNames = map[ESEvent]string{
	EvExec: "exec", EvExit: "exit", EvCreate: "create", EvWrite: "write",
	EvRename: "rename", EvUnlink: "unlink", EvMount: "mount",
	EvSessionLogin: "lw_session_login", EvSessionLogout: "lw_session_logout",
	EvSessionLock: "lw_session_lock", EvSessionUnlock: "lw_session_unlock",
	EvAuthenticate: "authentication", EvSSHLogin: "openssh_login", EvSSHLogout: "openssh_logout",
}

func (e ESEvent) String() string {
	if n, ok := esEventNames[e]; ok {
		return n
	}
	return fmt.Sprintf("es_event(%d)", uint16(e))
}

// Process flag bits (tags 0x15 / 0x25).
const (
	ProcPlatformBinary uint8 = 1 << 0 // es_process_t.is_platform_binary
	ProcPathTruncated  uint8 = 1 << 1 // executable path was truncated by ES
	ProcArgsTruncated  uint8 = 1 << 2 // the helper dropped arguments to fit MaxFrame
	procFlagsMask            = ProcPlatformBinary | ProcPathTruncated | ProcArgsTruncated
)

// File flag bits (tag 0x32).
const (
	FilePathTruncated    uint8 = 1 << 0
	FileNewPathTruncated uint8 = 1 << 1
	fileFlagsMask              = FilePathTruncated | FileNewPathTruncated
)

// AuthType is es_authentication_type_t, renumbered.
type AuthType uint8

const (
	AuthOD         AuthType = 1 // Open Directory (password)
	AuthTouchID    AuthType = 2
	AuthToken      AuthType = 3 // smart card / CryptoTokenKit
	AuthAutoUnlock AuthType = 4 // Apple Watch
)

func (a AuthType) String() string {
	switch a {
	case AuthOD:
		return "od"
	case AuthTouchID:
		return "touchid"
	case AuthToken:
		return "token"
	case AuthAutoUnlock:
		return "auto_unlock"
	}
	return "unknown"
}

// ClientStatus is the result of es_new_client (and es_subscribe) as the
// helper reports it in Hello.
type ClientStatus uint8

const (
	ClientOK              ClientStatus = 0
	ClientNotEntitled     ClientStatus = 1 // ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED
	ClientNotPermitted    ClientStatus = 2 // ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED (no Full Disk Access)
	ClientNotPrivileged   ClientStatus = 3 // ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED (not root)
	ClientTooManyClients  ClientStatus = 4 // ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS
	ClientInvalidArgument ClientStatus = 5 // ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT
	ClientInternal        ClientStatus = 6 // ES_NEW_CLIENT_RESULT_ERR_INTERNAL
	ClientSubscribeFailed ClientStatus = 7 // es_new_client worked, es_subscribe did not
	clientStatusMax                    = ClientSubscribeFailed
)

// Detail is the health text for a client status.
func (c ClientStatus) Detail() string {
	switch c {
	case ClientOK:
		return "ES client running"
	case ClientNotEntitled:
		return "ES client: not entitled (the helper's signature or provisioning profile lacks com.apple.developer.endpoint-security.client)"
	case ClientNotPermitted:
		return "ES client: not permitted (Full Disk Access not granted to the helper; push the PPPC profile)"
	case ClientNotPrivileged:
		return "ES client: not privileged (the helper is not running as root)"
	case ClientTooManyClients:
		return "ES client: too many ES clients on this Mac"
	case ClientInvalidArgument:
		return "ES client: invalid argument (helper bug)"
	case ClientInternal:
		return "ES client: internal error in endpointsecurityd"
	case ClientSubscribeFailed:
		return "ES client: es_subscribe failed (event types not supported on this macOS?)"
	}
	return fmt.Sprintf("ES client: unknown status %d", uint8(c))
}

// Verdict results (tag 0x90).
const (
	ResultAllow uint8 = 1
	ResultDeny  uint8 = 2
)

// ESProcess is es_process_t, reduced to what the agent uses.
type ESProcess struct {
	PID        int32
	PPID       int32 // original_ppid: the parent at fork, not a re-parented launchd
	PIDVersion uint32
	EUID       uint32
	EGID       uint32
	Flags      uint8
	Path       string // executable path (raw bytes; may be invalid UTF-8)
	SigningID  string // optional
	TeamID     string // optional; empty for platform binaries and ad-hoc signatures
	CDHash     string // optional; 40 lowercase hex characters
	StartTime  int64  // Unix ns
}

// Platform reports whether the process is an Apple platform binary.
func (p *ESProcess) Platform() bool { return p.Flags&ProcPlatformBinary != 0 }

// ESFile is the file an event acts on.
type ESFile struct {
	Path    string // source for rename
	NewPath string // rename destination; only for EvRename
	Flags   uint8
}

// ESMount is a mount event.
type ESMount struct {
	MountPoint string
	FSType     string
	Source     string // optional: f_mntfromname
}

// ESSession is a login-window, authentication or ssh event.
type ESSession struct {
	User        string // optional only for EvAuthenticate
	GraphicalID uint32 // login-window events
	AuthType    AuthType
	Success     bool
	Remote      string // ssh source address
}

// ESHello opens every connection from the helper.
type ESHello struct {
	HelperVersion string
	ClientStatus  ClientStatus
	Subscribed    uint64 // bit n set = ESEvent n subscribed (NOTIFY)
	OSVersion     string
}

// Subscribes reports whether bit e is set.
func (h *ESHello) Subscribes(e ESEvent) bool { return h.Subscribed&(1<<uint(e)) != 0 }

// ESStatus is the helper's periodic counters.
type ESStatus struct {
	NotifyDropped uint64 // NOTIFY messages dropped by the helper's queue
	AuthDefaulted uint64 // AUTH messages answered by the helper's deadline timer
	QueueDepth    uint32
}

// ESVerdict answers one AuthExec (by its Seq).
type ESVerdict struct {
	Result uint8
	Cache  bool
}

// ESMode tells the helper which optional subscriptions to hold.
type ESMode struct {
	AuthExec bool
}

// Message is one decoded frame. Which groups are set depends on Kind and
// Event; DecodeFrame guarantees the combination.
type Message struct {
	Kind     Kind
	Seq      uint64
	Event    ESEvent // Notify and AuthExec only
	Time     int64   // Unix ns; Notify and AuthExec
	Deadline int64   // Unix ns; AuthExec only

	Proc       *ESProcess // the acting process (for exec: the image calling exec)
	Target     *ESProcess // exec only: the new image
	Args       []string   // exec only, optional
	File       *ESFile
	ExitStatus int32 // EvExit: the raw wait(2) status
	Mount      *ESMount
	Session    *ESSession
	Hello      *ESHello
	Status     *ESStatus
	Verdict    *ESVerdict
	Mode       *ESMode
}

// ---- tags ----

const (
	tSeq      = 0x01
	tEvent    = 0x02
	tTime     = 0x03
	tDeadline = 0x04

	tProcBase   = 0x10 // +0..+10, see procTag*
	tTargetBase = 0x20
	tArgs       = 0x2B

	tFilePath    = 0x30
	tFileNewPath = 0x31
	tFileFlags   = 0x32

	tExitStatus = 0x40

	tMountPoint = 0x50
	tFSType     = 0x51
	tMountSrc   = 0x52

	tUser      = 0x60
	tGraphical = 0x61
	tAuthType  = 0x62
	tSuccess   = 0x63
	tRemote    = 0x64

	tHelperVer = 0x70
	tClient    = 0x71
	tSubscr    = 0x72
	tOSVer     = 0x73

	tDropped   = 0x80
	tDefaulted = 0x81
	tQueue     = 0x82

	tResult   = 0x90
	tCache    = 0x91
	tAuthMode = 0x92
)

// Offsets inside a process block.
const (
	pPID = iota
	pPPID
	pPIDVer
	pEUID
	pEGID
	pFlags
	pPath
	pSigningID
	pTeamID
	pCDHash
	pStart
	pCount
)

type spec struct {
	tag      uint8
	required bool
}

func procSpecs(base uint8) []spec {
	return []spec{
		{base + pPID, true}, {base + pPPID, true}, {base + pPIDVer, true},
		{base + pEUID, true}, {base + pEGID, true}, {base + pFlags, true},
		{base + pPath, true}, {base + pSigningID, false}, {base + pTeamID, false},
		{base + pCDHash, false}, {base + pStart, true},
	}
}

func join(parts ...[]spec) []spec {
	var out []spec
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

var (
	head       = []spec{{tSeq, true}, {tEvent, true}, {tTime, true}}
	headAuth   = []spec{{tSeq, true}, {tEvent, true}, {tTime, true}, {tDeadline, true}}
	procBlock  = procSpecs(tProcBase)
	targetBlk  = procSpecs(tTargetBase)
	fileBlock  = []spec{{tFilePath, true}, {tFileFlags, true}}
	renameBlk  = []spec{{tFilePath, true}, {tFileNewPath, true}, {tFileFlags, true}}
	lwBlock    = []spec{{tUser, true}, {tGraphical, true}}
	execSchema = join(head, procBlock, targetBlk, []spec{{tArgs, false}})
)

// schema returns the ordered field list for a kind and event, or nil.
func schema(k Kind, e ESEvent) []spec {
	switch k {
	case KindHello:
		return []spec{{tSeq, true}, {tHelperVer, true}, {tClient, true}, {tSubscr, true}, {tOSVer, true}}
	case KindStatus:
		return []spec{{tSeq, true}, {tDropped, true}, {tDefaulted, true}, {tQueue, true}}
	case KindVerdict:
		return []spec{{tSeq, true}, {tResult, true}, {tCache, true}}
	case KindClearCache:
		return []spec{{tSeq, true}}
	case KindMode:
		return []spec{{tSeq, true}, {tAuthMode, true}}
	case KindAuthExec:
		if e == EvExec {
			return join(headAuth, procBlock, targetBlk, []spec{{tArgs, false}})
		}
		return nil
	case KindNotify:
		switch e {
		case EvExec:
			return execSchema
		case EvExit:
			return join(head, procBlock, []spec{{tExitStatus, true}})
		case EvCreate, EvWrite, EvUnlink:
			return join(head, procBlock, fileBlock)
		case EvRename:
			return join(head, procBlock, renameBlk)
		case EvMount:
			return join(head, procBlock, []spec{{tMountPoint, true}, {tFSType, true}, {tMountSrc, false}})
		case EvSessionLogin, EvSessionLogout, EvSessionLock, EvSessionUnlock:
			return join(head, procBlock, lwBlock)
		case EvAuthenticate:
			return join(head, procBlock, []spec{{tUser, false}, {tAuthType, true}, {tSuccess, true}})
		case EvSSHLogin:
			return join(head, procBlock, []spec{{tUser, true}, {tSuccess, true}, {tRemote, true}})
		case EvSSHLogout:
			return join(head, procBlock, []spec{{tUser, true}, {tRemote, true}})
		}
	}
	return nil
}

// ---- errors ----

// ErrProtocol wraps every decoding error. The bridge drops the connection on
// any of them: after one bad frame the stream cannot be trusted.
var ErrProtocol = errors.New("es protocol")

func perr(format string, a ...interface{}) error {
	return fmt.Errorf("%w: %s", ErrProtocol, fmt.Sprintf(format, a...))
}

// ---- decoding ----

// ReadFrame reads exactly one frame from r. It checks the header before it
// allocates the payload, so a hostile length cannot make it allocate more
// than MaxPayload. io.EOF is returned only at a clean frame boundary.
func ReadFrame(r io.Reader, dir Direction) (*Message, error) {
	var h [HeaderSize]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, perr("truncated header")
		}
		return nil, err
	}
	kind, n, err := checkHeader(h[:], dir)
	if err != nil {
		return nil, err
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return nil, perr("truncated payload: %v", err)
	}
	return decodePayload(kind, p)
}

// DecodeFrame decodes b, which must hold exactly one frame.
func DecodeFrame(b []byte, dir Direction) (*Message, error) {
	if len(b) < HeaderSize {
		return nil, perr("frame shorter than header")
	}
	kind, n, err := checkHeader(b[:HeaderSize], dir)
	if err != nil {
		return nil, err
	}
	if len(b)-HeaderSize != n {
		return nil, perr("frame is %d bytes, header says %d", len(b), HeaderSize+n)
	}
	return decodePayload(kind, b[HeaderSize:])
}

func checkHeader(h []byte, dir Direction) (Kind, int, error) {
	if string(h[0:4]) != ProtoMagic {
		return 0, 0, perr("bad magic %q", h[0:4])
	}
	if h[4] != ProtoVersion {
		return 0, 0, perr("unsupported version %d (this agent speaks %d)", h[4], ProtoVersion)
	}
	k := Kind(h[5])
	d, ok := k.direction()
	if !ok {
		return 0, 0, perr("unknown kind %d", h[5])
	}
	if d != dir {
		return 0, 0, perr("kind %d not allowed in this direction", h[5])
	}
	if f := binary.LittleEndian.Uint16(h[6:8]); f != 0 {
		return 0, 0, perr("reserved header flags 0x%04x", f)
	}
	n := binary.LittleEndian.Uint32(h[8:12])
	if n > MaxPayload {
		return 0, 0, perr("payload %d bytes over limit %d", n, MaxPayload)
	}
	return k, int(n), nil
}

type field struct {
	tag uint8
	val []byte
}

func splitFields(p []byte) ([]field, error) {
	var out []field
	last := -1
	for len(p) > 0 {
		if len(p) < 3 {
			return nil, perr("truncated field header")
		}
		tag := p[0]
		n := int(binary.LittleEndian.Uint16(p[1:3]))
		p = p[3:]
		if int(tag) <= last {
			return nil, perr("tag 0x%02x out of order or repeated", tag)
		}
		last = int(tag)
		if n > len(p) {
			return nil, perr("tag 0x%02x length %d past end", tag, n)
		}
		out = append(out, field{tag, p[:n]})
		p = p[n:]
	}
	return out, nil
}

func decodePayload(k Kind, p []byte) (*Message, error) {
	fields, err := splitFields(p)
	if err != nil {
		return nil, err
	}
	m := &Message{Kind: k}
	// The event selects the schema, so read it first.
	for _, f := range fields {
		if f.tag == tEvent {
			if len(f.val) != 2 {
				return nil, perr("event: want 2 bytes")
			}
			m.Event = ESEvent(binary.LittleEndian.Uint16(f.val))
			if m.Event == 0 || m.Event > evMax {
				return nil, perr("unknown event %d", m.Event)
			}
		}
	}
	sc := schema(k, m.Event)
	if sc == nil {
		return nil, perr("event %s not allowed in kind %d", m.Event, k)
	}
	allowed := make(map[uint8]bool, len(sc))
	for _, s := range sc {
		allowed[s.tag] = true
	}
	seen := make(map[uint8]bool, len(fields))
	for _, f := range fields {
		if !allowed[f.tag] {
			return nil, perr("tag 0x%02x not allowed for kind %d event %s", f.tag, k, m.Event)
		}
		seen[f.tag] = true
		if err := m.setField(f.tag, f.val); err != nil {
			return nil, perr("tag 0x%02x: %v", f.tag, err)
		}
	}
	for _, s := range sc {
		if s.required && !seen[s.tag] {
			return nil, perr("required tag 0x%02x missing for kind %d event %s", s.tag, k, m.Event)
		}
	}
	if err := m.crossCheck(); err != nil {
		return nil, perr("%v", err)
	}
	return m, nil
}

// crossCheck applies rules that involve more than one field.
func (m *Message) crossCheck() error {
	if (m.Kind == KindNotify || m.Kind == KindAuthExec) && m.Event == EvExec {
		if m.Target.PID != m.Proc.PID {
			return fmt.Errorf("exec target pid %d differs from process pid %d", m.Target.PID, m.Proc.PID)
		}
	}
	if m.Kind == KindAuthExec {
		w := m.Deadline - m.Time
		if w <= 0 || w > MaxAuthWindow {
			return fmt.Errorf("deadline window %d ns out of range", w)
		}
	}
	if m.Kind == KindVerdict && m.Verdict.Result == ResultDeny && m.Verdict.Cache {
		return errors.New("a deny is never cached")
	}
	return nil
}

func u8(v []byte) (uint8, error) {
	if len(v) != 1 {
		return 0, fmt.Errorf("want 1 byte, got %d", len(v))
	}
	return v[0], nil
}

func u32(v []byte) (uint32, error) {
	if len(v) != 4 {
		return 0, fmt.Errorf("want 4 bytes, got %d", len(v))
	}
	return binary.LittleEndian.Uint32(v), nil
}

func u64(v []byte) (uint64, error) {
	if len(v) != 8 {
		return 0, fmt.Errorf("want 8 bytes, got %d", len(v))
	}
	return binary.LittleEndian.Uint64(v), nil
}

func boolean(v []byte) (bool, error) {
	b, err := u8(v)
	if err != nil {
		return false, err
	}
	if b > 1 {
		return false, fmt.Errorf("bool must be 0 or 1, got %d", b)
	}
	return b == 1, nil
}

func timeNS(v []byte) (int64, error) {
	x, err := u64(v)
	if err != nil {
		return 0, err
	}
	t := int64(x)
	if t < minTimeNS || t > maxTimeNS {
		return 0, fmt.Errorf("time %d out of range", t)
	}
	return t, nil
}

func nonNeg32(v []byte) (int32, error) {
	x, err := u32(v)
	if err != nil {
		return 0, err
	}
	if int32(x) < 0 {
		return 0, fmt.Errorf("negative value %d", int32(x))
	}
	return int32(x), nil
}

// pathStr: absolute, 1..MaxPathLen bytes, no NUL. Any other byte is allowed
// (see the package comment on unusual names).
func pathStr(v []byte) (string, error) {
	if len(v) == 0 || len(v) > MaxPathLen {
		return "", fmt.Errorf("path length %d out of range", len(v))
	}
	if v[0] != '/' {
		return "", errors.New("path is not absolute")
	}
	if bytes.IndexByte(v, 0) >= 0 {
		return "", errors.New("path contains NUL")
	}
	return string(v), nil
}

// rawStr: 1..max bytes, no NUL.
func rawStr(v []byte, max int) (string, error) {
	if len(v) == 0 || len(v) > max {
		return "", fmt.Errorf("length %d out of range 1..%d", len(v), max)
	}
	if bytes.IndexByte(v, 0) >= 0 {
		return "", errors.New("contains NUL")
	}
	return string(v), nil
}

// textStr: 1..max bytes of valid UTF-8 without control characters.
func textStr(v []byte, max int) (string, error) {
	if len(v) == 0 || len(v) > max {
		return "", fmt.Errorf("length %d out of range 1..%d", len(v), max)
	}
	if !utf8.Valid(v) {
		return "", errors.New("not valid UTF-8")
	}
	for _, r := range string(v) {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return "", fmt.Errorf("control character U+%04X", r)
		}
	}
	return string(v), nil
}

// asciiStr: 1..max printable ASCII bytes, no space, each byte in extra or
// alphanumeric when extra is non-empty.
func asciiStr(v []byte, max int, extra string) (string, error) {
	if len(v) == 0 || len(v) > max {
		return "", fmt.Errorf("length %d out of range 1..%d", len(v), max)
	}
	for _, c := range v {
		alnum := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if extra == "" {
			if c <= 0x20 || c >= 0x7f {
				return "", fmt.Errorf("byte 0x%02x not printable ASCII", c)
			}
		} else if !alnum && bytes.IndexByte([]byte(extra), c) < 0 {
			return "", fmt.Errorf("byte 0x%02x not allowed", c)
		}
	}
	return string(v), nil
}

func teamID(v []byte) (string, error) {
	if len(v) != 10 {
		return "", fmt.Errorf("team id must be 10 characters, got %d", len(v))
	}
	for _, c := range v {
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')) {
			return "", fmt.Errorf("team id byte 0x%02x not A-Z0-9", c)
		}
	}
	return string(v), nil
}

func decodeArgs(v []byte) ([]string, error) {
	if len(v) < 2 {
		return nil, errors.New("truncated argument count")
	}
	n := int(binary.LittleEndian.Uint16(v))
	if n == 0 || n > MaxArgs {
		return nil, fmt.Errorf("argument count %d out of range 1..%d", n, MaxArgs)
	}
	v = v[2:]
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		if len(v) < 2 {
			return nil, fmt.Errorf("argument %d: truncated length", i)
		}
		l := int(binary.LittleEndian.Uint16(v))
		v = v[2:]
		if l > len(v) {
			return nil, fmt.Errorf("argument %d: length past end", i)
		}
		if bytes.IndexByte(v[:l], 0) >= 0 {
			return nil, fmt.Errorf("argument %d contains NUL", i)
		}
		out = append(out, string(v[:l]))
		v = v[l:]
	}
	if len(v) != 0 {
		return nil, fmt.Errorf("%d trailing bytes after arguments", len(v))
	}
	return out, nil
}

func (m *Message) proc(base uint8) *ESProcess {
	pp := &m.Proc
	if base == tTargetBase {
		pp = &m.Target
	}
	if *pp == nil {
		*pp = &ESProcess{}
	}
	return *pp
}

func (m *Message) setField(tag uint8, v []byte) error {
	var err error
	switch {
	case tag >= tProcBase && tag < tProcBase+pCount, tag >= tTargetBase && tag < tTargetBase+pCount:
		base := uint8(tProcBase)
		if tag >= tTargetBase {
			base = tTargetBase
		}
		return setProcField(m.proc(base), tag-base, v)
	}
	switch tag {
	case tSeq:
		m.Seq, err = u64(v)
		if err == nil && m.Seq == 0 {
			err = errors.New("seq must be > 0")
		}
	case tEvent:
		// read before the loop
	case tTime:
		m.Time, err = timeNS(v)
	case tDeadline:
		m.Deadline, err = timeNS(v)
	case tArgs:
		m.Args, err = decodeArgs(v)
	case tFilePath, tFileNewPath, tFileFlags:
		if m.File == nil {
			m.File = &ESFile{}
		}
		switch tag {
		case tFilePath:
			m.File.Path, err = pathStr(v)
		case tFileNewPath:
			m.File.NewPath, err = pathStr(v)
		default:
			m.File.Flags, err = u8(v)
			if err == nil && m.File.Flags&^fileFlagsMask != 0 {
				err = fmt.Errorf("reserved file flags 0x%02x", m.File.Flags)
			}
			if err == nil && m.Event != EvRename && m.File.Flags&FileNewPathTruncated != 0 {
				err = errors.New("new-path flag on a non-rename event")
			}
		}
	case tExitStatus:
		var x uint32
		x, err = u32(v)
		m.ExitStatus = int32(x)
	case tMountPoint, tFSType, tMountSrc:
		if m.Mount == nil {
			m.Mount = &ESMount{}
		}
		switch tag {
		case tMountPoint:
			m.Mount.MountPoint, err = pathStr(v)
		case tFSType:
			m.Mount.FSType, err = asciiStr(v, 15, "_-.")
		default:
			m.Mount.Source, err = rawStr(v, MaxPathLen)
		}
	case tUser, tGraphical, tAuthType, tSuccess, tRemote:
		if m.Session == nil {
			m.Session = &ESSession{}
		}
		s := m.Session
		switch tag {
		case tUser:
			s.User, err = textStr(v, MaxNameLen)
		case tGraphical:
			s.GraphicalID, err = u32(v)
		case tAuthType:
			var b uint8
			b, err = u8(v)
			s.AuthType = AuthType(b)
			if err == nil && (b == 0 || b > uint8(AuthAutoUnlock)) {
				err = fmt.Errorf("unknown auth type %d", b)
			}
		case tSuccess:
			s.Success, err = boolean(v)
		default:
			s.Remote, err = asciiStr(v, MaxNameLen, "")
		}
	case tHelperVer, tClient, tSubscr, tOSVer:
		if m.Hello == nil {
			m.Hello = &ESHello{}
		}
		h := m.Hello
		switch tag {
		case tHelperVer:
			h.HelperVersion, err = asciiStr(v, 32, ".+-")
		case tClient:
			var b uint8
			b, err = u8(v)
			h.ClientStatus = ClientStatus(b)
			if err == nil && h.ClientStatus > clientStatusMax {
				err = fmt.Errorf("unknown client status %d", b)
			}
		case tSubscr:
			h.Subscribed, err = u64(v)
			if err == nil && h.Subscribed&^validSubscriptions != 0 {
				err = fmt.Errorf("unknown subscription bits 0x%x", h.Subscribed&^validSubscriptions)
			}
		default:
			h.OSVersion, err = textStr(v, 64)
		}
	case tDropped, tDefaulted, tQueue:
		if m.Status == nil {
			m.Status = &ESStatus{}
		}
		switch tag {
		case tDropped:
			m.Status.NotifyDropped, err = u64(v)
		case tDefaulted:
			m.Status.AuthDefaulted, err = u64(v)
		default:
			m.Status.QueueDepth, err = u32(v)
		}
	case tResult, tCache:
		if m.Verdict == nil {
			m.Verdict = &ESVerdict{}
		}
		if tag == tResult {
			m.Verdict.Result, err = u8(v)
			if err == nil && m.Verdict.Result != ResultAllow && m.Verdict.Result != ResultDeny {
				err = fmt.Errorf("unknown result %d", m.Verdict.Result)
			}
		} else {
			m.Verdict.Cache, err = boolean(v)
		}
	case tAuthMode:
		m.Mode = &ESMode{}
		m.Mode.AuthExec, err = boolean(v)
	default:
		err = errors.New("unknown tag")
	}
	return err
}

// validSubscriptions has bit n set for each known ESEvent n.
var validSubscriptions = func() uint64 {
	var v uint64
	for e := ESEvent(1); e <= evMax; e++ {
		v |= 1 << uint(e)
	}
	return v
}()

func setProcField(p *ESProcess, off uint8, v []byte) error {
	var err error
	switch off {
	case pPID:
		p.PID, err = nonNeg32(v)
	case pPPID:
		p.PPID, err = nonNeg32(v)
	case pPIDVer:
		p.PIDVersion, err = u32(v)
	case pEUID:
		p.EUID, err = u32(v)
	case pEGID:
		p.EGID, err = u32(v)
	case pFlags:
		p.Flags, err = u8(v)
		if err == nil && p.Flags&^procFlagsMask != 0 {
			err = fmt.Errorf("reserved process flags 0x%02x", p.Flags)
		}
	case pPath:
		p.Path, err = pathStr(v)
	case pSigningID:
		p.SigningID, err = textStr(v, MaxNameLen)
	case pTeamID:
		p.TeamID, err = teamID(v)
	case pCDHash:
		if len(v) != 20 {
			return fmt.Errorf("cdhash must be 20 bytes, got %d", len(v))
		}
		p.CDHash = hex.EncodeToString(v)
	case pStart:
		p.StartTime, err = timeNS(v)
	}
	return err
}

// ---- encoding ----

// EncodeFrame encodes m. It refuses a message that DecodeFrame would refuse:
// the result is decoded again before it is returned, so the agent never
// sends a frame the helper must reject.
func EncodeFrame(m *Message) ([]byte, error) {
	if m == nil {
		return nil, perr("nil message")
	}
	dir, ok := m.Kind.direction()
	if !ok {
		return nil, perr("unknown kind %d", m.Kind)
	}
	sc := schema(m.Kind, m.Event)
	if sc == nil {
		return nil, perr("event %s not allowed in kind %d", m.Event, m.Kind)
	}
	var p bytes.Buffer
	for _, s := range sc {
		val, present, err := m.fieldBytes(s.tag)
		if err != nil {
			return nil, perr("tag 0x%02x: %v", s.tag, err)
		}
		if !present {
			if s.required {
				return nil, perr("required tag 0x%02x has no value", s.tag)
			}
			continue
		}
		if len(val) > 0xffff {
			return nil, perr("tag 0x%02x value %d bytes", s.tag, len(val))
		}
		p.WriteByte(s.tag)
		var l [2]byte
		binary.LittleEndian.PutUint16(l[:], uint16(len(val)))
		p.Write(l[:])
		p.Write(val)
	}
	if p.Len() > MaxPayload {
		return nil, perr("payload %d bytes over limit %d", p.Len(), MaxPayload)
	}
	out := make([]byte, HeaderSize, HeaderSize+p.Len())
	copy(out, ProtoMagic)
	out[4] = ProtoVersion
	out[5] = byte(m.Kind)
	binary.LittleEndian.PutUint32(out[8:12], uint32(p.Len()))
	out = append(out, p.Bytes()...)
	if _, err := DecodeFrame(out, dir); err != nil {
		return nil, err
	}
	return out, nil
}

func le16(x uint16) []byte { b := make([]byte, 2); binary.LittleEndian.PutUint16(b, x); return b }
func le32(x uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, x); return b }
func le64(x uint64) []byte { b := make([]byte, 8); binary.LittleEndian.PutUint64(b, x); return b }

func b2u(b bool) []byte {
	if b {
		return []byte{1}
	}
	return []byte{0}
}

// str returns an optional string field: absent when empty.
func str(s string) ([]byte, bool, error) { return []byte(s), s != "", nil }

func (m *Message) fieldBytes(tag uint8) ([]byte, bool, error) {
	switch {
	case tag >= tProcBase && tag < tProcBase+pCount:
		return procBytes(m.Proc, tag-tProcBase)
	case tag >= tTargetBase && tag < tTargetBase+pCount:
		return procBytes(m.Target, tag-tTargetBase)
	}
	switch tag {
	case tSeq:
		return le64(m.Seq), true, nil
	case tEvent:
		return le16(uint16(m.Event)), true, nil
	case tTime:
		return le64(uint64(m.Time)), true, nil
	case tDeadline:
		return le64(uint64(m.Deadline)), true, nil
	case tArgs:
		if len(m.Args) == 0 {
			return nil, false, nil
		}
		if len(m.Args) > MaxArgs {
			return nil, false, fmt.Errorf("%d arguments over limit", len(m.Args))
		}
		b := le16(uint16(len(m.Args)))
		for _, a := range m.Args {
			if len(a) > 0xffff {
				return nil, false, errors.New("argument too long")
			}
			b = append(b, le16(uint16(len(a)))...)
			b = append(b, a...)
		}
		return b, true, nil
	case tExitStatus:
		return le32(uint32(m.ExitStatus)), true, nil
	}
	switch tag {
	case tFilePath, tFileNewPath, tFileFlags:
		if m.File == nil {
			return nil, false, errors.New("file group missing")
		}
		switch tag {
		case tFilePath:
			return str(m.File.Path)
		case tFileNewPath:
			return str(m.File.NewPath)
		}
		return []byte{m.File.Flags}, true, nil
	case tMountPoint, tFSType, tMountSrc:
		if m.Mount == nil {
			return nil, false, errors.New("mount group missing")
		}
		switch tag {
		case tMountPoint:
			return str(m.Mount.MountPoint)
		case tFSType:
			return str(m.Mount.FSType)
		}
		return str(m.Mount.Source)
	case tUser, tGraphical, tAuthType, tSuccess, tRemote:
		s := m.Session
		if s == nil {
			return nil, false, errors.New("session group missing")
		}
		switch tag {
		case tUser:
			return str(s.User)
		case tGraphical:
			return le32(s.GraphicalID), true, nil
		case tAuthType:
			return []byte{byte(s.AuthType)}, true, nil
		case tSuccess:
			return b2u(s.Success), true, nil
		}
		return str(s.Remote)
	case tHelperVer, tClient, tSubscr, tOSVer:
		h := m.Hello
		if h == nil {
			return nil, false, errors.New("hello group missing")
		}
		switch tag {
		case tHelperVer:
			return str(h.HelperVersion)
		case tClient:
			return []byte{byte(h.ClientStatus)}, true, nil
		case tSubscr:
			return le64(h.Subscribed), true, nil
		}
		return str(h.OSVersion)
	case tDropped, tDefaulted, tQueue:
		s := m.Status
		if s == nil {
			return nil, false, errors.New("status group missing")
		}
		switch tag {
		case tDropped:
			return le64(s.NotifyDropped), true, nil
		case tDefaulted:
			return le64(s.AuthDefaulted), true, nil
		}
		return le32(s.QueueDepth), true, nil
	case tResult, tCache:
		if m.Verdict == nil {
			return nil, false, errors.New("verdict group missing")
		}
		if tag == tResult {
			return []byte{m.Verdict.Result}, true, nil
		}
		return b2u(m.Verdict.Cache), true, nil
	case tAuthMode:
		if m.Mode == nil {
			return nil, false, errors.New("mode group missing")
		}
		return b2u(m.Mode.AuthExec), true, nil
	}
	return nil, false, errors.New("unknown tag")
}

func procBytes(p *ESProcess, off uint8) ([]byte, bool, error) {
	if p == nil {
		return nil, false, errors.New("process group missing")
	}
	switch off {
	case pPID:
		return le32(uint32(p.PID)), true, nil
	case pPPID:
		return le32(uint32(p.PPID)), true, nil
	case pPIDVer:
		return le32(p.PIDVersion), true, nil
	case pEUID:
		return le32(p.EUID), true, nil
	case pEGID:
		return le32(p.EGID), true, nil
	case pFlags:
		return []byte{p.Flags}, true, nil
	case pPath:
		return str(p.Path)
	case pSigningID:
		return str(p.SigningID)
	case pTeamID:
		return str(p.TeamID)
	case pCDHash:
		if p.CDHash == "" {
			return nil, false, nil
		}
		b, err := hex.DecodeString(p.CDHash)
		if err != nil || len(b) != 20 || hex.EncodeToString(b) != p.CDHash {
			return nil, false, errors.New("cdhash must be 40 lowercase hex characters")
		}
		return b, true, nil
	case pStart:
		return le64(uint64(p.StartTime)), true, nil
	}
	return nil, false, errors.New("unknown process field")
}

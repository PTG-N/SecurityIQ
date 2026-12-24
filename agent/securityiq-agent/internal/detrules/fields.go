package detrules

import (
	"encoding/base64"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/securityiq/agent/internal/events"
)

// fieldKind says how a field may be compared.
type fieldKind int

const (
	kindText fieldKind = iota
	kindNumber
	kindBool // raw.elevated
)

// Fields is the closed field catalogue (DETECTION-CONTENT.md 2.1).
var Fields = map[string]fieldKind{
	"event_type": kindText, "user_name": kindText,
	"process.process_name": kindText, "process.process_path": kindText, "process.command_line": kindText,
	"process.parent_name": kindText, "process.parent_path": kindText, "process.signer": kindText,
	"process.process_sha256": kindText, "process.pid": kindNumber, "process.ppid": kindNumber,
	"process.encoded_command": kindText,
	"file.file_path":          kindText, "file.old_file_path": kindText, "file.file_hash": kindText, "file.file_size": kindNumber,
	"registry.registry_key": kindText, "registry.registry_value": kindText, "registry.registry_data": kindText,
	"network.protocol": kindText, "network.direction": kindText, "network.source_ip": kindText,
	"network.source_port": kindNumber, "network.destination_ip": kindText, "network.destination_port": kindNumber,
	"network.domain":        kindText,
	"network.domain_length": kindNumber, "network.domain_max_label": kindNumber,
	"network.domain_entropy": kindNumber, "network.domain_digit_ratio": kindNumber,
	"raw.outcome": kindText, "raw.logon_type": kindText, "raw.failure_reason": kindText, "raw.account_class": kindText,
	"raw.remote_host": kindText, "raw.workstation": kindText, "raw.auth_package": kindText, "raw.elevated": kindBool,
	"raw.repeat_count": kindNumber,
}

// value is one extracted field value. A missing field has ok=false.
type value struct {
	ok    bool
	isNum bool
	num   float64
	text  string // canonical text form (numbers and booleans too)
}

func textValue(s string) value {
	if s == "" {
		return value{}
	}
	return value{ok: true, text: trimInput(s)}
}

func numValue(f float64) value {
	return value{ok: true, isNum: true, num: f, text: formatNumber(f)}
}

// formatNumber matches JavaScript's String(n) for the integers and
// two-decimal values the catalogue produces.
func formatNumber(f float64) string {
	if f == math.Trunc(f) && math.Abs(f) < 1e15 {
		return strconv.FormatInt(int64(f), 10)
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// record wraps one event with its derived fields computed lazily.
type record struct {
	e       *events.Event
	encoded *value
	domain  *domainStats
}

type domainStats struct {
	length, maxLabel  int
	entropy, digitRat float64
	ok                bool
}

func (r *record) get(field string) value {
	e := r.e
	switch field {
	case "event_type":
		return textValue(string(e.Type))
	case "user_name":
		return textValue(e.User)
	}
	if strings.HasPrefix(field, "process.") {
		p := e.Process
		if p == nil {
			return value{}
		}
		switch field {
		case "process.process_name":
			return textValue(p.Name)
		case "process.process_path":
			return textValue(p.Path)
		case "process.command_line":
			return textValue(p.CmdLine)
		case "process.parent_name":
			return textValue(p.ParentName)
		case "process.parent_path":
			return textValue(p.ParentPath)
		case "process.signer":
			return textValue(p.Signer)
		case "process.process_sha256":
			return textValue(p.SHA256)
		case "process.pid":
			if p.PID == 0 {
				return value{}
			}
			return numValue(float64(p.PID))
		case "process.ppid":
			if p.PPID == 0 {
				return value{}
			}
			return numValue(float64(p.PPID))
		case "process.encoded_command":
			if r.encoded == nil {
				v := encodedCommand(p.Name, p.CmdLine)
				r.encoded = &v
			}
			return *r.encoded
		}
		return value{}
	}
	if strings.HasPrefix(field, "file.") {
		f := e.File
		if f == nil {
			return value{}
		}
		switch field {
		case "file.file_path":
			return textValue(f.Path)
		case "file.old_file_path":
			return textValue(f.OldPath)
		case "file.file_hash":
			return textValue(f.SHA256)
		case "file.file_size":
			if f.Size == 0 {
				return value{}
			}
			return numValue(float64(f.Size))
		}
		return value{}
	}
	if strings.HasPrefix(field, "registry.") {
		g := e.Registry
		if g == nil {
			return value{}
		}
		switch field {
		case "registry.registry_key":
			return textValue(g.Key)
		case "registry.registry_value":
			return textValue(g.Value)
		case "registry.registry_data":
			return textValue(g.Data)
		}
		return value{}
	}
	if strings.HasPrefix(field, "network.") {
		n := e.Network
		if n == nil {
			return value{}
		}
		switch field {
		case "network.protocol":
			return textValue(n.Protocol)
		case "network.direction":
			return textValue(n.Direction)
		case "network.source_ip":
			return textValue(n.SrcIP)
		case "network.destination_ip":
			return textValue(n.DstIP)
		case "network.domain":
			return textValue(n.Domain)
		case "network.source_port":
			if n.SrcPort == 0 {
				return value{}
			}
			return numValue(float64(n.SrcPort))
		case "network.destination_port":
			if n.DstPort == 0 {
				return value{}
			}
			return numValue(float64(n.DstPort))
		}
		if r.domain == nil {
			d := computeDomain(n.Domain)
			r.domain = &d
		}
		if !r.domain.ok {
			return value{}
		}
		switch field {
		case "network.domain_length":
			return numValue(float64(r.domain.length))
		case "network.domain_max_label":
			return numValue(float64(r.domain.maxLabel))
		case "network.domain_entropy":
			return numValue(r.domain.entropy)
		case "network.domain_digit_ratio":
			return numValue(r.domain.digitRat)
		}
		return value{}
	}
	if strings.HasPrefix(field, "raw.") {
		if e.Raw == nil {
			return value{}
		}
		v, ok := e.Raw[strings.TrimPrefix(field, "raw.")]
		if !ok || v == nil {
			return value{}
		}
		return rawValue(v)
	}
	return value{}
}

// rawValue converts a raw_event value: strings, numbers and booleans only.
func rawValue(v interface{}) value {
	switch x := v.(type) {
	case string:
		return textValue(x)
	case bool:
		if x {
			return value{ok: true, text: "true"}
		}
		return value{ok: true, text: "false"}
	case float64:
		return numValue(x)
	case float32:
		return numValue(float64(x))
	case int:
		return numValue(float64(x))
	case int32:
		return numValue(float64(x))
	case int64:
		return numValue(float64(x))
	case uint32:
		return numValue(float64(x))
	case uint64:
		return numValue(float64(x))
	case uint16:
		return numValue(float64(x))
	}
	return value{}
}

var powershellNames = map[string]bool{
	"powershell.exe": true, "pwsh.exe": true, "powershell_ise.exe": true, "powershell": true, "pwsh": true,
}

var b64Re = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)

// encodedNames are the accepted spellings of -EncodedCommand: any prefix of
// "encodedcommand" (PowerShell accepts unambiguous prefixes) and "ec".
func isEncodedFlag(tok string) bool {
	if len(tok) < 2 || (tok[0] != '-' && tok[0] != '/') {
		return false
	}
	name := asciiLower(tok[1:])
	if name == "ec" {
		return true
	}
	return strings.HasPrefix("encodedcommand", name)
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		p = p[i+1:]
	}
	return asciiLower(p)
}

// encodedCommand decodes PowerShell's -EncodedCommand argument (UTF-16LE
// base64), the same way as the TypeScript engine.
func encodedCommand(name, cmd string) value {
	if !powershellNames[baseName(name)] || cmd == "" {
		return value{}
	}
	toks := strings.Fields(trimInput(cmd))
	for i := 0; i+1 < len(toks); i++ {
		if !isEncodedFlag(strings.Trim(toks[i], `"'`)) {
			continue
		}
		arg := strings.Trim(toks[i+1], `"'`)
		if len(arg)%4 != 0 || !b64Re.MatchString(arg) {
			return value{}
		}
		raw, err := base64.StdEncoding.DecodeString(arg)
		if err != nil || len(raw)%2 != 0 || len(raw) == 0 {
			return value{}
		}
		if len(raw) > MaxInput {
			raw = raw[:MaxInput]
		}
		u := make([]uint16, len(raw)/2)
		for j := range u {
			u[j] = uint16(raw[2*j]) | uint16(raw[2*j+1])<<8
		}
		return textValue(string(utf16.Decode(u)))
	}
	return value{}
}

func round2(f float64) float64 { return math.Round(f*100) / 100 }

func computeDomain(d string) domainStats {
	d = strings.TrimSuffix(asciiLower(strings.TrimSpace(d)), ".")
	if d == "" || len(d) > 253*4 {
		return domainStats{}
	}
	labels := strings.Split(d, ".")
	longest := ""
	for _, l := range labels {
		if len(l) > len(longest) {
			longest = l
		}
	}
	if longest == "" {
		return domainStats{}
	}
	counts := map[byte]int{}
	digits := 0
	for i := 0; i < len(longest); i++ {
		counts[longest[i]]++
		if longest[i] >= '0' && longest[i] <= '9' {
			digits++
		}
	}
	n := float64(len(longest))
	// Sum in byte order so both engines add in the same order.
	var ent float64
	for c := 0; c < 256; c++ {
		if k := counts[byte(c)]; k > 0 {
			p := float64(k) / n
			ent -= p * math.Log2(p)
		}
	}
	return domainStats{ok: true, length: len(d), maxLabel: len(longest), entropy: round2(ent), digitRat: round2(float64(digits) / n)}
}

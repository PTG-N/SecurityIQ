package devicecontrol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Actions a policy may name.
const (
	ActAllow    = "allow"
	ActAudit    = "audit"
	ActReadOnly = "read_only"
	ActBlock    = "block"
)

// Classes (events.DeviceClasses).
const (
	ClassMassStorage = "mass_storage"
	ClassMTP         = "mtp"
	ClassCDDVD       = "cd_dvd"
	ClassBluetooth   = "bluetooth"
	ClassPrinter     = "printer"
	ClassAudio       = "audio"
	ClassVideo       = "video"
	ClassSmartCard   = "smart_card"
	ClassNetwork     = "network"
	ClassHID         = "hid"
	ClassHub         = "hub"
	ClassOther       = "other"
)

// removableClasses follow default_action; the others only an explicit
// classes entry, so a broad default never takes away a printer, a headset
// or the network (DEVICE-CONTROL.md section 2).
var removableClasses = map[string]bool{
	ClassMassStorage: true, ClassMTP: true, ClassCDDVD: true, ClassBluetooth: true, ClassOther: true,
}

var explicitClasses = map[string]bool{
	ClassPrinter: true, ClassAudio: true, ClassVideo: true, ClassSmartCard: true, ClassNetwork: true,
}

// protectedClasses are never blocked; a policy that tries is refused.
var protectedClasses = map[string]bool{ClassHID: true, ClassHub: true}

// readOnlyClasses are the only ones read_only is defined for.
var readOnlyClasses = map[string]bool{ClassMassStorage: true, ClassCDDVD: true}

// Limits.
const (
	maxListEntries          = 2000
	maxNotifyRunes          = 500
	defaultPollSeconds      = 2
	defaultMaxExceptionHrs  = 24
	maxExceptionHoursPolicy = 168
	modeEnforce             = "enforce"
	modeAudit               = "audit"
)

var (
	vidPidRe  = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{4}$`)
	deviceRe  = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{4}(:[A-Za-z0-9._-]{1,64})?$`)
	noteMaxRn = 200
)

// ListEntry is one allow-list device: "vvvv:pppp" or "vvvv:pppp:serial".
type ListEntry struct {
	ID   string `json:"id"`
	Note string `json:"note,omitempty"`
}

// ModelEntry is one approved hardware-encrypted storage model ("vvvv:pppp").
type ModelEntry struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// Config is the `devicecontrol` policy section (docs/agent/CONTRACTS.md).
// The control plane composes the base policy and the device group's
// override before signing, so the agent never needs to know its group.
type Config struct {
	Enabled           *bool             `json:"enabled,omitempty"`
	Mode              string            `json:"mode,omitempty"`
	DefaultAction     string            `json:"default_action,omitempty"`
	Classes           map[string]string `json:"classes,omitempty"`
	AllowList         []ListEntry       `json:"allow_list,omitempty"`
	EncryptedModels   []ModelEntry      `json:"encrypted_models,omitempty"`
	NotifyText        string            `json:"notify_text,omitempty"`
	MaxExceptionHours int               `json:"max_exception_hours,omitempty"`
	PollSeconds       int               `json:"poll_interval_seconds,omitempty"`
	LinuxStrict       bool              `json:"linux_strict,omitempty"`
}

// compiled is a validated section.
type compiled struct {
	cfg        Config
	enabled    bool
	audit      bool
	def        string
	classes    map[string]string
	allowExact map[string]bool // vvvv:pppp:serial
	allowModel map[string]bool // vvvv:pppp
	encrypted  map[string]bool // vvvv:pppp
	sha256     string          // of the exact section bytes; "" when absent
	raw        []byte
}

func sectionSHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func emptySection(raw []byte) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || string(t) == "null"
}

// parseConfig validates a section. Unknown keys are refused: a typo in a
// blocking policy must not silently allow or block.
func parseConfig(raw json.RawMessage) (*compiled, error) {
	var cfg Config
	c := &compiled{classes: map[string]string{}, allowExact: map[string]bool{}, allowModel: map[string]bool{}, encrypted: map[string]bool{}}
	if !emptySection(raw) {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("devicecontrol policy: %w", err)
		}
		if dec.More() {
			return nil, fmt.Errorf("devicecontrol policy: trailing data")
		}
		c.raw = append([]byte(nil), raw...)
		c.sha256 = sectionSHA256(raw)
	}
	c.enabled = cfg.Enabled == nil || *cfg.Enabled
	switch cfg.Mode {
	case "", modeEnforce:
		cfg.Mode = modeEnforce
	case modeAudit:
		c.audit = true
	default:
		return nil, fmt.Errorf("devicecontrol policy: mode %q: want enforce or audit", cfg.Mode)
	}
	if cfg.DefaultAction == "" {
		cfg.DefaultAction = ActAllow
	}
	switch cfg.DefaultAction {
	case ActAllow, ActAudit, ActBlock:
	case ActReadOnly:
		// read_only exists only for mass_storage and cd_dvd; as a default it
		// would mean "block" for the other removable classes. Refuse rather
		// than guess.
		return nil, fmt.Errorf("devicecontrol policy: default_action read_only is not allowed (set it per class)")
	default:
		return nil, fmt.Errorf("devicecontrol policy: default_action %q: want allow, audit or block", cfg.DefaultAction)
	}
	c.def = cfg.DefaultAction
	names := make([]string, 0, len(cfg.Classes))
	for k := range cfg.Classes {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, class := range names {
		act := cfg.Classes[class]
		if !removableClasses[class] && !explicitClasses[class] && !protectedClasses[class] {
			return nil, fmt.Errorf("devicecontrol policy: unknown class %q", class)
		}
		switch act {
		case ActAllow, ActAudit, ActBlock, ActReadOnly:
		default:
			return nil, fmt.Errorf("devicecontrol policy: classes.%s: action %q: want allow, audit, read_only or block", class, act)
		}
		if protectedClasses[class] && act != ActAllow && act != ActAudit {
			return nil, fmt.Errorf("devicecontrol policy: classes.%s may not be %s: keyboards, mice and hubs are never blocked", class, act)
		}
		if act == ActReadOnly && !readOnlyClasses[class] {
			return nil, fmt.Errorf("devicecontrol policy: classes.%s: read_only exists only for mass_storage and cd_dvd", class)
		}
		c.classes[class] = act
	}
	if len(cfg.AllowList) > maxListEntries || len(cfg.EncryptedModels) > maxListEntries {
		return nil, fmt.Errorf("devicecontrol policy: at most %d allow_list and %d encrypted_models entries", maxListEntries, maxListEntries)
	}
	for i, e := range cfg.AllowList {
		if !deviceRe.MatchString(e.ID) {
			return nil, fmt.Errorf("devicecontrol policy: allow_list[%d].id %q: want vvvv:pppp or vvvv:pppp:serial (lowercase hex ids)", i, e.ID)
		}
		if utf8.RuneCountInString(e.Note) > noteMaxRn {
			return nil, fmt.Errorf("devicecontrol policy: allow_list[%d].note longer than %d characters", i, noteMaxRn)
		}
		if strings.Count(e.ID, ":") == 2 {
			c.allowExact[e.ID] = true
		} else {
			c.allowModel[e.ID] = true
		}
	}
	for i, e := range cfg.EncryptedModels {
		if !vidPidRe.MatchString(e.ID) {
			return nil, fmt.Errorf("devicecontrol policy: encrypted_models[%d].id %q: want vvvv:pppp (lowercase hex ids)", i, e.ID)
		}
		if utf8.RuneCountInString(e.Name) > noteMaxRn {
			return nil, fmt.Errorf("devicecontrol policy: encrypted_models[%d].name longer than %d characters", i, noteMaxRn)
		}
		c.encrypted[e.ID] = true
	}
	if utf8.RuneCountInString(cfg.NotifyText) > maxNotifyRunes {
		return nil, fmt.Errorf("devicecontrol policy: notify_text longer than %d characters", maxNotifyRunes)
	}
	if strings.ContainsAny(cfg.NotifyText, "\x00") {
		return nil, fmt.Errorf("devicecontrol policy: notify_text contains NUL")
	}
	switch {
	case cfg.MaxExceptionHours == 0:
		cfg.MaxExceptionHours = defaultMaxExceptionHrs
	case cfg.MaxExceptionHours < 1 || cfg.MaxExceptionHours > maxExceptionHoursPolicy:
		return nil, fmt.Errorf("devicecontrol policy: max_exception_hours %d: want 1-%d", cfg.MaxExceptionHours, maxExceptionHoursPolicy)
	}
	switch {
	case cfg.PollSeconds == 0:
		cfg.PollSeconds = defaultPollSeconds
	case cfg.PollSeconds < 1 || cfg.PollSeconds > 60:
		return nil, fmt.Errorf("devicecontrol policy: poll_interval_seconds %d: want 1-60", cfg.PollSeconds)
	}
	c.cfg = cfg
	return c, nil
}

// enforcing reports whether this section can change anything.
func (c *compiled) enforcing() bool {
	if c == nil || !c.enabled || c.audit {
		return false
	}
	if c.def == ActBlock {
		return true
	}
	for _, a := range c.classes {
		if a == ActBlock || a == ActReadOnly {
			return true
		}
	}
	return false
}

// classAction is the class step of the precedence (step 5).
func (c *compiled) classAction(class string) string {
	if a, ok := c.classes[class]; ok {
		return a
	}
	if removableClasses[class] {
		return c.def
	}
	return ActAllow
}

// deviceKeyIDs returns "vvvv:pppp" and "vvvv:pppp:serial" (when the serial
// is usable) for a device; both empty when the ids are unknown.
func deviceKeyIDs(vid, pid, serial string) (model, exact string) {
	if len(vid) != 4 || len(pid) != 4 {
		return "", ""
	}
	model = vid + ":" + pid
	if serial != "" && deviceRe.MatchString(model+":"+serial) {
		exact = model + ":" + serial
	}
	return model, exact
}

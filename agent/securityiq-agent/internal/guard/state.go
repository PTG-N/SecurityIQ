package guard

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Files under <state root>/guard (0700, files 0600). The watchdog and
// `authorize-uninstall` read and write some of them while the agent runs, so
// every write is an atomic rename.
const (
	dirName          = "guard"
	stateFile        = "state.json"
	runningFile      = "running"
	plannedStopFile  = "planned-stop.json"
	protectionFile   = "uninstall-protection.json"
	usedFile         = "uninstall-used.json"
	codeFile         = "code-verifier.json"
	queueDir         = "queue"
	maxQueuedRecords = 200
)

// Dir is the guard's directory under a state root.
func Dir(stateRoot string) string { return filepath.Join(stateRoot, dirName) }

// Trip is one module's tripped circuit breaker.
type Trip struct {
	Reason string                 `json:"reason"` // enforcement_rate, crash, budget, crash_loop
	Detail map[string]interface{} `json:"detail,omitempty"`
	At     time.Time              `json:"at"`
}

// SafeModeRecord is safe mode turned on by SET_SAFE_MODE.
type SafeModeRecord struct {
	CommandID string    `json:"command_id"`
	Reason    string    `json:"reason"`
	At        time.Time `json:"at"`
}

// persisted is state.json.
type persisted struct {
	SafeModeCommand *SafeModeRecord        `json:"safe_mode_command,omitempty"`
	Tripped         map[string]Trip        `json:"tripped,omitempty"`
	Crashes         map[string][]time.Time `json:"crashes,omitempty"`
	UncleanExits    []time.Time            `json:"unclean_exits,omitempty"`
	PolicyHighWater uint64                 `json:"policy_high_water,omitempty"`
	LastWall        time.Time              `json:"last_wall,omitempty"`
	BinarySHA256    string                 `json:"binary_sha256,omitempty"`
	BinaryVersion   string                 `json:"binary_version,omitempty"`
	FileHashes      map[string]string      `json:"file_hashes,omitempty"`
	// RestartRequested: a module was turned on by policy; the next start
	// is a planned restart.
	RestartRequested bool `json:"restart_requested,omitempty"`
}

// PlannedStop is planned-stop.json: the agent may stop (and the watchdog
// must not restart it) until Until.
type PlannedStop struct {
	Purpose string    `json:"purpose"` // uninstall, stop, restart
	TokenID string    `json:"token_id,omitempty"`
	Until   time.Time `json:"until"`
	At      time.Time `json:"at"`
}

// Valid reports whether the planned stop still holds at now.
func (p *PlannedStop) Valid(now time.Time) bool { return p != nil && now.Before(p.Until) }

// Record is one queued event written by a process other than the running
// agent (watchdog, authorize-uninstall) or before the agent could emit.
type Record struct {
	Event    string                 `json:"event"` // agent_tamper or agent_health
	Kind     string                 `json:"kind"`
	Severity string                 `json:"severity"`
	Source   string                 `json:"source"` // agent, watchdog, authorize-uninstall
	At       time.Time              `json:"at"`
	Detail   map[string]interface{} `json:"detail,omitempty"`
}

func writeJSON(path string, v interface{}) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return err
	}
	if _, err = tmp.Write(append(raw, '\n')); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		_ = os.Chmod(tmp.Name(), 0o600)
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

func readJSON(path string, v interface{}) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() > 4<<20 {
		return errors.New(filepath.Base(path) + " is too large")
	}
	return json.NewDecoder(f).Decode(v)
}

// ReadPlannedStop returns the planned stop record, or nil.
func ReadPlannedStop(stateRoot string) *PlannedStop {
	var p PlannedStop
	if err := readJSON(filepath.Join(Dir(stateRoot), plannedStopFile), &p); err != nil {
		return nil
	}
	return &p
}

// WritePlannedStop records a planned stop.
func WritePlannedStop(stateRoot string, p PlannedStop) error {
	return writeJSON(filepath.Join(Dir(stateRoot), plannedStopFile), p)
}

// ClearPlannedStop removes the planned stop record.
func ClearPlannedStop(stateRoot string) { os.Remove(filepath.Join(Dir(stateRoot), plannedStopFile)) }

// QueueRecord stores a record for the agent to emit. At most
// maxQueuedRecords are kept; beyond that the newest are dropped (a flood
// from a local attacker must not fill the disk).
func QueueRecord(stateRoot string, r Record) error {
	dir := filepath.Join(Dir(stateRoot), queueDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if ents, err := os.ReadDir(dir); err == nil && len(ents) >= maxQueuedRecords {
		return errors.New("guard record queue is full")
	}
	if r.At.IsZero() {
		r.At = time.Now().UTC()
	}
	name := r.At.UTC().Format("20060102T150405.000000000") + "-" + r.Kind + ".json"
	return writeJSON(filepath.Join(dir, name), r)
}

// drainQueue returns queued records in time order and removes them.
func drainQueue(stateRoot string) []Record {
	dir := filepath.Join(Dir(stateRoot), queueDir)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	names := []string{}
	for _, e := range ents {
		if e.Type().IsRegular() && filepath.Ext(e.Name()) == ".json" {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	out := []Record{}
	for _, n := range names {
		var r Record
		p := filepath.Join(dir, n)
		if err := readJSON(p, &r); err == nil && (r.Event == "agent_tamper" || r.Event == "agent_health") {
			out = append(out, r)
		}
		os.Remove(p)
	}
	return out
}

// protection is uninstall-protection.json, written whenever policy applies.
type protection struct {
	Enabled bool      `json:"enabled"`
	At      time.Time `json:"at"`
}

// codeVerifier is code-verifier.json (SET_UNINSTALL_CODE).
type codeVerifier struct {
	Verifier   string    `json:"verifier"`
	Generation string    `json:"generation"`
	At         time.Time `json:"at"`
}

// usedRecord is uninstall-used.json.
type usedRecord struct {
	Tokens      []string    `json:"tokens,omitempty"`
	SpentCodes  []string    `json:"spent_codes,omitempty"` // generations
	Failures    []time.Time `json:"failures,omitempty"`
	LockedUntil time.Time   `json:"locked_until,omitempty"`
}

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// intent is a baseline item a verified APPLY_CONFIG_BASELINE put under
// enforcement, with the command that authorised it (rule 7: the drift
// re-apply of an enforce_continuous item acts only on this).
type intent struct {
	Item            Item      `json:"item"`
	CommandID       string    `json:"command_id"`
	ApprovalRef     string    `json:"approval_ref,omitempty"`
	BaselineID      string    `json:"baseline_id,omitempty"`
	BaselineVersion string    `json:"baseline_version,omitempty"`
	SetAt           time.Time `json:"set_at"`
}

// record is the value a remediation found before SecurityIQ first changed
// it. It is written and fsynced before the change and kept across later
// re-applies, so REVERT_CONFIG restores the original, not an intermediate.
type record struct {
	Prev      json.RawMessage `json:"prev"`
	ChangedAt time.Time       `json:"changed_at"`
	CommandID string          `json:"command_id"`
}

// state is the module's only durable state: <StateDir>/config-state.json.
type state struct {
	Intents map[string]intent `json:"intents"`
	Records map[string]record `json:"records"`
	// Drifted remembers which intents were last seen out of compliance, so
	// a drift is reported once per flip (also across restarts).
	Drifted map[string]bool `json:"drifted"`
}

func newState() state {
	return state{Intents: map[string]intent{}, Records: map[string]record{}, Drifted: map[string]bool{}}
}

const stateFile = "config-state.json"

// loadState reads the state. A missing file is an empty state; a corrupt one
// is an error (the module then refuses to change anything rather than lose
// the records of what to restore).
func loadState(dir string) (state, error) {
	st := newState()
	raw, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return newState(), fmt.Errorf("%s is corrupt: %w", stateFile, err)
	}
	if st.Intents == nil {
		st.Intents = map[string]intent{}
	}
	if st.Records == nil {
		st.Records = map[string]record{}
	}
	if st.Drifted == nil {
		st.Drifted = map[string]bool{}
	}
	return st, nil
}

// saveState writes atomically and durably: temporary file, fsync, rename,
// fsync of the directory.
func saveState(dir string, st state) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, stateFile+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, filepath.Join(dir, stateFile)); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync() // not supported on every OS; the rename is already durable on NTFS
		d.Close()
	}
	return nil
}

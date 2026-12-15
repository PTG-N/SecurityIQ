package devicecontrol

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// State files under the module StateDir (rule 7: module-private files).
const (
	appliedFile    = "applied.json"
	exceptionsFile = "exceptions.json"
	enforcedFile   = "enforced.json"
)

// appliedState is the last verified APPLY_DEVICE_CONTROL: the section it
// authorised, byte for byte. It is what Start re-applies.
type appliedState struct {
	CommandID    string    `json:"command_id"`
	PolicySHA256 string    `json:"policy_sha256"`
	Section      []byte    `json:"section"`
	AppliedAt    time.Time `json:"applied_at"`
}

// exception is one verified ALLOW_DEVICE_TEMPORARILY.
type exception struct {
	CommandID string    `json:"command_id"`
	Device    string    `json:"device"`
	ExpiresAt time.Time `json:"expires_at"`
	GrantedAt time.Time `json:"granted_at"`
}

func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func saveJSON(dir, name string, v interface{}) error {
	if dir == "" {
		return errors.New("no state directory")
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, name), raw)
}

// loadJSON returns (false, nil) when the file does not exist.
func loadJSON(dir, name string, v interface{}) (bool, error) {
	if dir == "" {
		return false, nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return false, fmt.Errorf("%s: %w", name, err)
	}
	return true, nil
}

func removeState(dir, name string) error {
	if dir == "" {
		return nil
	}
	err := os.Remove(filepath.Join(dir, name))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

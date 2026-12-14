package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/securityiq/agent/internal/config"
	"github.com/securityiq/agent/internal/sigkey"
)

// credentials are what enrolment returned. The command key is the only
// trust anchor for jobs; it is never taken from anywhere else.
type credentials struct {
	TenantID          string `json:"tenant_id"`
	ClientCertificate string `json:"client_certificate"`
	CommandPublicKey  string `json:"command_public_key"` // base64 of the enrolment bytes
}

const credentialsFile = "scanner-credentials.json"

func loadCredentials(stateDir string) (*credentials, sigkey.PublicKey, error) {
	path := filepath.Join(stateDir, credentialsFile)
	if err := config.CheckPrivateFile(path); err != nil {
		return nil, sigkey.PublicKey{}, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, sigkey.PublicKey{}, err
	}
	var c credentials
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, sigkey.PublicKey{}, fmt.Errorf("corrupt %s: %w", credentialsFile, err)
	}
	kb, err := base64.StdEncoding.DecodeString(c.CommandPublicKey)
	if err != nil {
		return nil, sigkey.PublicKey{}, fmt.Errorf("corrupt command key in %s", credentialsFile)
	}
	key, err := sigkey.Parse(kb)
	if err != nil {
		return nil, sigkey.PublicKey{}, err
	}
	if c.TenantID == "" || c.ClientCertificate == "" {
		return nil, sigkey.PublicKey{}, fmt.Errorf("incomplete %s", credentialsFile)
	}
	return &c, key, nil
}

func (c *credentials) save(stateDir string) error {
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writePrivate(filepath.Join(stateDir, credentialsFile), raw)
}

// writePrivate writes a 0600 file atomically.
func writePrivate(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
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
	return os.Rename(tmp.Name(), path)
}

// seenJobs is the durable replay store: a job id accepted once is never
// run again on this node, also after a restart.
type seenJobs struct {
	mu   sync.Mutex
	path string
	ids  map[string]bool
}

const seenFile = "scan-jobs-seen.json"
const maxSeen = 20000

func loadSeen(stateDir string) (*seenJobs, error) {
	s := &seenJobs{path: filepath.Join(stateDir, seenFile), ids: map[string]bool{}}
	if err := config.CheckPrivateFile(s.path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, err
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return nil, err
	}
	var ids []string
	if err := json.Unmarshal(raw, &ids); err != nil {
		// A corrupt replay store refuses to start: it cannot prove which
		// jobs already ran.
		return nil, fmt.Errorf("corrupt %s: %w", seenFile, err)
	}
	for _, id := range ids {
		s.ids[id] = true
	}
	return s, nil
}

func (s *seenJobs) Seen(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ids[id]
}

// Record persists id before the job runs.
func (s *seenJobs) Record(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ids[id] = true
	ids := make([]string, 0, len(s.ids))
	for k := range s.ids {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	if len(ids) > maxSeen {
		// Job ids carry no order; expired jobs are refused anyway, so the
		// oldest-looking ids are dropped only past a very large bound.
		ids = ids[len(ids)-maxSeen:]
	}
	raw, _ := json.Marshal(ids)
	return writePrivate(s.path, raw)
}

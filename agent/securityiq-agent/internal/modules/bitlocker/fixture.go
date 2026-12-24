package bitlocker

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// fixture is a file-backed BitLocker stand-in for the local pilot on Linux
// (-tags bitlockerfixture, SECURITYIQ_BITLOCKER_FIXTURE=<dir>) and for unit
// tests. <dir>/bitlocker.json holds the TPM, the volumes and, for recovery
// password protectors, the fixture's own generated passwords (test data,
// never real keys). Encryption completes on the second status read.
type fixture struct {
	mu   sync.Mutex
	path string
}

type fixtureProtector struct {
	ID       string `json:"id"`
	Type     int    `json:"type"`
	Password string `json:"password,omitempty"`
}

type fixtureVolume struct {
	Volume
	Protectors []fixtureProtector `json:"protectors"`
}

type fixtureState struct {
	TPM     TPM             `json:"tpm"`
	Volumes []fixtureVolume `json:"volumes"`
	Calls   []string        `json:"calls,omitempty"` // modes run, for tests
}

func newFixture(dir string) *fixture {
	return &fixture{path: filepath.Join(dir, "bitlocker.json")}
}

func (f *fixture) Method() string { return "fixture" }

func (f *fixture) load() (*fixtureState, error) {
	raw, err := os.ReadFile(f.path)
	if errors.Is(err, os.ErrNotExist) {
		// Default: an unencrypted OS volume with a ready TPM.
		return &fixtureState{TPM: TPM{Present: true, Ready: true},
			Volumes: []fixtureVolume{{Volume: Volume{Letter: "C:", VolumeType: 0}}}}, nil
	}
	if err != nil {
		return nil, err
	}
	var s fixtureState
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("fixture: %v", err)
	}
	return &s, nil
}

func (f *fixture) save(s *fixtureState) error {
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.path)
}

func (f *fixture) with(mode string, fn func(s *fixtureState) error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, err := f.load()
	if err != nil {
		return err
	}
	if err := fn(s); err != nil {
		return err
	}
	s.Calls = append(s.Calls, mode)
	if len(s.Calls) > 200 {
		s.Calls = s.Calls[len(s.Calls)-200:]
	}
	return f.save(s)
}

func (s *fixtureState) vol(letter string) (*fixtureVolume, error) {
	for i := range s.Volumes {
		if s.Volumes[i].Letter == letter {
			return &s.Volumes[i], nil
		}
	}
	return nil, errors.New("no encryptable volume " + letter)
}

func (f *fixture) Status(context.Context) (Status, error) {
	var out Status
	err := f.with("status", func(s *fixtureState) error {
		out.TPM = s.TPM
		for i := range s.Volumes {
			v := &s.Volumes[i]
			if v.Conversion == 2 { // encrypting: done at the next read
				if v.Percentage >= 50 {
					v.Conversion, v.Percentage, v.Protection = 1, 100, 1
				} else {
					v.Percentage = 50
				}
			}
			vv := v.Volume
			vv.Protectors = nil
			for _, p := range v.Protectors {
				vv.Protectors = append(vv.Protectors, Protector{ID: p.ID, Type: p.Type})
			}
			out.Volumes = append(out.Volumes, vv)
		}
		return nil
	})
	return out, err
}

func (f *fixture) ReadRecovery(_ context.Context, volume string) ([]Recovery, error) {
	var out []Recovery
	err := f.with("read-recovery", func(s *fixtureState) error {
		v, err := s.vol(volume)
		if err != nil {
			return err
		}
		for _, p := range v.Protectors {
			if p.Type == 3 {
				out = append(out, Recovery{ID: p.ID, Password: []byte(p.Password)})
			}
		}
		return nil
	})
	return out, err
}

func (f *fixture) add(mode, volume string, typ int) (string, error) {
	id := newGUID()
	err := f.with(mode, func(s *fixtureState) error {
		v, err := s.vol(volume)
		if err != nil {
			return err
		}
		if typ == 1 && !s.TPM.Ready {
			return errors.New("ProtectKeyWithTPM returned 0x80284008 (TPM not ready)")
		}
		p := fixtureProtector{ID: id, Type: typ}
		if typ == 3 {
			p.Password = newRecoveryPassword()
		}
		v.Protectors = append(v.Protectors, p)
		return nil
	})
	return id, err
}

func (f *fixture) AddRecovery(_ context.Context, volume string) (string, error) {
	return f.add("add-recovery", volume, 3)
}

func (f *fixture) AddTPM(_ context.Context, volume string) (string, error) {
	return f.add("add-tpm", volume, 1)
}

func (f *fixture) DeleteProtector(_ context.Context, volume, id string) error {
	return f.with("delete-protector", func(s *fixtureState) error {
		v, err := s.vol(volume)
		if err != nil {
			return err
		}
		kept := v.Protectors[:0]
		found := false
		for _, p := range v.Protectors {
			if p.ID == id {
				found = true
				continue
			}
			kept = append(kept, p)
		}
		if !found {
			return errors.New("DeleteKeyProtector returned 0x80310008 (not found)")
		}
		v.Protectors = kept
		return nil
	})
}

func (f *fixture) Encrypt(_ context.Context, volume string) error {
	return f.with("encrypt", func(s *fixtureState) error {
		v, err := s.vol(volume)
		if err != nil {
			return err
		}
		if v.Conversion != 0 {
			return errors.New("Encrypt returned 0x80310030 (not fully decrypted)")
		}
		v.Conversion, v.Percentage, v.Method = 2, 1, 7
		return nil
	})
}

func newGUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := strings.ToUpper(fmt.Sprintf("%x", b[:]))
	return "{" + h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32] + "}"
}

// newRecoveryPassword makes a fixture password in BitLocker's shape: eight
// groups of six digits, each a multiple of 11.
func newRecoveryPassword() string {
	parts := make([]string, 8)
	for i := range parts {
		n, _ := rand.Int(rand.Reader, big.NewInt(65536))
		parts[i] = fmt.Sprintf("%06d", n.Int64()*11)
	}
	return strings.Join(parts, "-")
}

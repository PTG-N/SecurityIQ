// Package dlp is endpoint data loss prevention (decision 15,
// docs/agent/scope/netdata.md). It inspects files copied to removable media
// (mount points learnt from devicecontrol's device_connect events) and files
// in policy-listed watched folders with typed detectors, and reports match
// COUNTS only (dlp_match). It audits by default. Blocking, which moves a
// matching copy off the removable media into the agent quarantine, happens
// only while APPLY_DLP_POLICY holds for the exact section (rule 7). User mode
// only; no file system filter driver, so the block is after the copy.
//
// Not covered: browser uploads, email, cloud and SaaS apps, printing,
// clipboard, network shares, PDF and image-only documents.
package dlp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/securityiq/agent/internal/command/pathsafe"
)

// Removable-media actions.
const (
	ActionAudit = "audit"
	ActionBlock = "block"
)

// Bounds.
const (
	maxWatchedFolders = 32
	maxExtensions     = 64
)

// DefaultExtensions are scanned when the policy lists none.
var DefaultExtensions = []string{"txt", "csv", "tsv", "json", "xml", "md", "log", "yaml", "yml", "ini", "conf", "sql",
	"html", "htm", "rtf", "eml", "docx", "xlsx", "pptx"}

// RemovableConfig: files copied to removable media.
type RemovableConfig struct {
	Enabled bool   `json:"enabled"`
	Action  string `json:"action"`
}

// Config is the `dlp` policy section. Unknown keys refuse it.
type Config struct {
	Enabled           bool            `json:"enabled"`
	Detectors         []Detector      `json:"detectors"`
	WatchedFolders    []string        `json:"watched_folders"`
	WatchInterval     string          `json:"watch_interval"`
	Extensions        []string        `json:"extensions"`
	MaxFileBytes      int64           `json:"max_file_bytes"`
	MaxFilesPerMinute int             `json:"max_files_per_minute"`
	MaxDepth          int             `json:"max_depth"`
	MaxFilesPerSweep  int             `json:"max_files_per_sweep"`
	RemovableMedia    RemovableConfig `json:"removable_media"`
}

func defaults() Config {
	return Config{WatchInterval: "60s", MaxFileBytes: 10 << 20, MaxFilesPerMinute: 120, MaxDepth: 8, MaxFilesPerSweep: 10000,
		RemovableMedia: RemovableConfig{Enabled: true, Action: ActionAudit}}
}

type compiled struct {
	cfg       Config
	sha256    string
	detectors []*compiledDetector
	interval  time.Duration
	exts      map[string]bool
}

var extRE = regexp.MustCompile(`^[a-z0-9]{1,10}$`)

// sectionSHA256 is the hash APPLY_DLP_POLICY names: the exact section bytes.
func sectionSHA256(section []byte) string {
	s := sha256.Sum256(section)
	return hex.EncodeToString(s[:])
}

func emptySection(section []byte) bool {
	t := bytes.TrimSpace(section)
	return len(t) == 0 || bytes.Equal(t, []byte("null"))
}

func parseConfig(section json.RawMessage) (*compiled, error) {
	c := defaults()
	sha := ""
	if !emptySection(section) {
		sha = sectionSHA256(section)
		dec := json.NewDecoder(bytes.NewReader(section))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return nil, fmt.Errorf("dlp section: %v", err)
		}
		if dec.More() {
			return nil, errors.New("dlp section: trailing data")
		}
	}
	out := &compiled{cfg: c, sha256: sha, exts: map[string]bool{}}
	d, err := time.ParseDuration(c.WatchInterval)
	if err != nil || d < 10*time.Second || d > time.Hour {
		return nil, errors.New("watch_interval must be 10s-1h")
	}
	out.interval = d
	if c.MaxFileBytes < 1024 || c.MaxFileBytes > 50<<20 {
		return nil, errors.New("max_file_bytes must be 1024-52428800")
	}
	if c.MaxFilesPerMinute < 1 || c.MaxFilesPerMinute > 1200 {
		return nil, errors.New("max_files_per_minute must be 1-1200")
	}
	if c.MaxDepth < 1 || c.MaxDepth > 16 {
		return nil, errors.New("max_depth must be 1-16")
	}
	if c.MaxFilesPerSweep < 100 || c.MaxFilesPerSweep > 100000 {
		return nil, errors.New("max_files_per_sweep must be 100-100000")
	}
	if c.RemovableMedia.Action != ActionAudit && c.RemovableMedia.Action != ActionBlock {
		return nil, errors.New("removable_media.action must be audit or block")
	}
	if len(c.WatchedFolders) > maxWatchedFolders {
		return nil, fmt.Errorf("watched_folders: at most %d", maxWatchedFolders)
	}
	for _, p := range c.WatchedFolders {
		if err := pathsafe.LocalAbs(p); err != nil {
			return nil, fmt.Errorf("watched_folders: %q: %v", p, err)
		}
	}
	exts := c.Extensions
	if len(exts) == 0 {
		exts = DefaultExtensions
	}
	if len(exts) > maxExtensions {
		return nil, fmt.Errorf("extensions: at most %d", maxExtensions)
	}
	for _, e := range exts {
		if !extRE.MatchString(e) {
			return nil, fmt.Errorf("extensions: %q must be 1-10 lowercase letters or digits, no dot", e)
		}
		out.exts[e] = true
	}
	if len(c.Detectors) > MaxDetectors {
		return nil, fmt.Errorf("detectors: at most %d", MaxDetectors)
	}
	seen := map[string]bool{}
	for _, dd := range c.Detectors {
		cd, err := compileDetector(dd)
		if err != nil {
			return nil, err
		}
		if seen[dd.ID] {
			return nil, fmt.Errorf("detector id %s is not unique", dd.ID)
		}
		seen[dd.ID] = true
		out.detectors = append(out.detectors, cd)
	}
	return out, nil
}

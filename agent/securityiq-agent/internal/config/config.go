// Package config holds agent runtime configuration.
//
// Configuration precedence: defaults < config file < environment < CLI flags.
// Nothing here is secret; credentials live in the OS keystore (see identity).
package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

type Config struct {
	// ServerURL is the SecurityIQ ingest endpoint.
	ServerURL string `json:"server_url"`

	// EnrolmentSecret is a one-time token supplied by the MDM at install.
	// It is burned on first successful enrolment and never persisted after.
	EnrolmentSecret string `json:"enrolment_secret,omitempty"`

	// StateDir holds the fact cache, spool and device identity.
	StateDir string `json:"state_dir"`

	// RuleBundlePath is the local rule bundle. In production this is refreshed
	// from the server and signature-verified before it replaces the cached copy.
	RuleBundlePath string `json:"rule_bundle_path"`

	// FastInterval covers heartbeat + volatile checks (is EDR running?).
	FastInterval time.Duration `json:"-"`
	// SlowInterval covers the full posture sweep. Jittered — see supervisor.
	SlowInterval time.Duration `json:"-"`

	// Resource guards. An agent that makes laptops feel slow gets uninstalled.
	MaxSpoolBytes  int64 `json:"max_spool_bytes"`
	MaxBatchEvents int   `json:"max_batch_events"`
	// MaxSoftwarePackageBytes caps one INSTALL_SOFTWARE package. Packages
	// are streamed to disk, so this bounds disk use, not memory. 0 = 2 GB.
	MaxSoftwarePackageBytes int64 `json:"max_software_package_bytes"`
	// MaxArtefactUploadBytes caps one COLLECT_ARTEFACT bundle upload; a
	// larger bundle is refused before anything is sent. 0 = 200 MiB.
	MaxArtefactUploadBytes int64 `json:"max_artefact_upload_bytes"`

	// CAFile is the PEM file pinning the control-plane CA. Required for
	// every command that talks to the server: the system roots are never
	// used (security review SR-05).
	CAFile string `json:"ca_file"`

	// InsecureTLS skips server verification. Every client refuses it
	// unless the binary was built with the devtls tag
	// (controlplane.DevTLS); a release build fails closed instead.
	InsecureTLS bool `json:"insecure_skip_verify"`
}

func Default() Config {
	return Config{
		// No default: the URL must be an explicit https:// address.
		ServerURL: os.Getenv("SECURITYIQ_SERVER"),
		CAFile:    os.Getenv("SECURITYIQ_CA_FILE"),
		// No default: a missing token must fail closed, never fall back to a
		// shared development secret that every installed agent would know.
		EnrolmentSecret:         os.Getenv("SECURITYIQ_ENROLMENT_SECRET"),
		StateDir:                envOr("SECURITYIQ_STATE_DIR", defaultStateDir()),
		RuleBundlePath:          envOr("SECURITYIQ_RULES", "rules/baseline.json"),
		FastInterval:            5 * time.Minute,
		SlowInterval:            1 * time.Hour,
		MaxSpoolBytes:           500 << 20, // 500 MB
		MaxBatchEvents:          200,
		MaxSoftwarePackageBytes: 2 << 30,   // 2 GB
		MaxArtefactUploadBytes:  200 << 20, // 200 MiB
		InsecureTLS:             os.Getenv("SECURITYIQ_INSECURE") == "1",
	}
}

// Load reads an optional JSON config file layered over the defaults.
func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func defaultStateDir() string {
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(os.Getenv("ProgramData"), "SecurityIQ")
	case "darwin":
		// Root-owned parents only: Homebrew hands /usr/local/var to a user
		// (security review SR-06).
		return "/Library/Application Support/SecurityIQ"
	default:
		return "/var/lib/securityiq"
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

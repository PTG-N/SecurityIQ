package bitlocker

import (
	"context"
	"errors"
	"regexp"
	"strings"
)

// Protector types (Win32_EncryptableVolume KeyProtectorType).
var protectorTypes = map[int]string{
	0: "unknown", 1: "tpm", 2: "external_key", 3: "recovery_password", 4: "tpm_pin", 5: "tpm_startup_key",
	6: "tpm_pin_startup_key", 7: "public_key", 8: "password", 9: "tpm_certificate", 10: "ad_account",
}

// Encryption methods (GetEncryptionMethod).
var encryptionMethods = map[int]string{
	0: "none", 1: "AES 128 with diffuser", 2: "AES 256 with diffuser", 3: "AES 128", 4: "AES 256",
	5: "hardware", 6: "XTS-AES 128", 7: "XTS-AES 256",
}

// Conversion states (GetConversionStatus).
var conversions = map[int]string{
	0: "decrypted", 1: "encrypted", 2: "encrypting", 3: "decrypting", 4: "paused", 5: "paused",
}

// Protector is one key protector: id and type, never key material.
type Protector struct {
	ID   string `json:"id"`
	Type int    `json:"type"`
}

// Volume is one volume as the backend reads it.
type Volume struct {
	Letter     string      `json:"letter"`
	VolumeType int         `json:"volume_type"` // 0 OS, 1 fixed data, 2 removable
	Protection int         `json:"protection"`  // 0 off, 1 on, 2 unknown
	Conversion int         `json:"conversion"`
	Percentage int         `json:"percentage"`
	Method     int         `json:"method"`
	Protectors []Protector `json:"protectors"`
}

// TPM is the TPM state.
type TPM struct {
	Present bool `json:"present"`
	Ready   bool `json:"ready"`
}

// Status is one read of every volume.
type Status struct {
	TPM     TPM      `json:"tpm"`
	Volumes []Volume `json:"volumes"`
}

// Recovery is one recovery password protector with its password. Password
// is cleared by the caller after use and never logged.
type Recovery struct {
	ID       string
	Password []byte
}

// backend reads and changes BitLocker through fixed calls only.
type backend interface {
	Method() string
	Status(ctx context.Context) (Status, error)
	ReadRecovery(ctx context.Context, volume string) ([]Recovery, error)
	AddRecovery(ctx context.Context, volume string) (string, error)
	AddTPM(ctx context.Context, volume string) (string, error)
	DeleteProtector(ctx context.Context, volume, id string) error
	Encrypt(ctx context.Context, volume string) error
}

// platformBackend is set by backend_windows.go; nil elsewhere.
var platformBackend func(stateDir string) backend

// fixtureBackend is set by fixture_tag.go (-tags bitlockerfixture).
var fixtureBackend func(dir string) backend

var (
	volumeRe    = regexp.MustCompile(`^[A-Z]:$`)
	protectorRe = regexp.MustCompile(`^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$`)
	passwordRe  = regexp.MustCompile(`^[0-9]{6}(-[0-9]{6}){7}$`)
)

// volumeArg converts a command's volume ("c") to "C:".
func volumeArg(v string) (string, error) {
	if len(v) != 1 || v[0] < 'a' || v[0] > 'z' {
		return "", errors.New("volume must be one lower-case drive letter")
	}
	return strings.ToUpper(v) + ":", nil
}

// protectorArg converts a command's protectorId to "{UPPER}".
func protectorArg(p string) (string, error) {
	id := "{" + strings.ToUpper(p) + "}"
	if !protectorRe.MatchString(id) {
		return "", errors.New("protectorId must be a lower-case GUID without braces")
	}
	return id, nil
}

func checkVolume(v string) error {
	if !volumeRe.MatchString(v) {
		return errors.New("bad volume")
	}
	return nil
}

func checkProtector(id string) error {
	if !protectorRe.MatchString(id) {
		return errors.New("bad protector id")
	}
	return nil
}

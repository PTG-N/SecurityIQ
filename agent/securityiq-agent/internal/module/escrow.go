package module

import (
	"context"
	"errors"
)

// KeyEscrow is an optional Runtime capability (decision 17, SME MGT-02.1;
// docs/agent/BITLOCKER-RANSOMWARE.md 2.2, 2.3): send one BitLocker recovery
// password, already SEALED by the module to the control plane's escrow key
// (internal/escrow), over the mutual-TLS control-plane channel with the
// agent's request signature. The runtime never sees the password; it only
// forwards the sealed message. It fails closed (ErrNoKeyEscrow) before
// enrolment or when the agent has no escrow route.
type KeyEscrow interface {
	EscrowRecoveryKey(ctx context.Context, req EscrowRequest) (EscrowAck, error)
}

// EscrowRequest is one sealed recovery password (proto BitLockerEscrowRequest).
type EscrowRequest struct {
	CommandID   string // the ESCROW / ROTATE / ENABLE command
	Volume      string // drive letter, "C:"
	ProtectorID string // "{GUID}", upper case
	KeyID       string // the bitlocker section's escrow_key_id
	// EphemeralPublicKey (uncompressed P-256 point), Nonce (12 bytes) and
	// Ciphertext (AES-256-GCM, tag appended): escrow.Sealed.
	EphemeralPublicKey []byte
	Nonce              []byte
	Ciphertext         []byte
}

// EscrowAck is the control plane's answer (proto BitLockerEscrowAck).
// Fingerprint is HMAC-SHA256 with the message's MAC key over the protector
// id and the password (escrow.Fingerprint): the module compares it to its
// own, so a stored value that differs is a failed escrow.
type EscrowAck struct {
	Stored      bool   `json:"stored"`
	EscrowID    string `json:"escrow_id"`
	Fingerprint []byte `json:"fingerprint"`
}

// ErrNoKeyEscrow: the agent cannot escrow (not enrolled, or no route).
var ErrNoKeyEscrow = errors.New("key escrow is not available on this agent")

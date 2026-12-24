package agent

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/securityiq/agent/internal/module"
)

// escrowPath is the BitLocker key escrow call (WIRE.md "BitLocker key
// escrow", decision 17).
const escrowPath = "bitlocker/escrow"

type escrowBody struct {
	DeviceID           string `json:"device_id"`
	CommandID          string `json:"command_id"`
	Volume             string `json:"volume"`
	ProtectorID        string `json:"protector_id"`
	KeyID              string `json:"key_id"`
	EphemeralPublicKey []byte `json:"ephemeral_public_key"`
	Nonce              []byte `json:"nonce"`
	Ciphertext         []byte `json:"ciphertext"`
}

// escrowRecoveryKey implements agentrt.Host.Escrow: one signed mTLS call
// with the already-sealed message. Refused before enrolment.
func (a *Agent) escrowRecoveryKey(ctx context.Context, req module.EscrowRequest) (module.EscrowAck, error) {
	var ack module.EscrowAck
	a.credMu.RLock()
	enrolled := a.creds != nil && a.creds.ClientCertificate != ""
	a.credMu.RUnlock()
	if !enrolled || a.client == nil {
		return ack, module.ErrNoKeyEscrow
	}
	if req.CommandID == "" || req.ProtectorID == "" || len(req.Ciphertext) == 0 || len(req.Ciphertext) > 4096 {
		return ack, errors.New("key escrow: malformed sealed message")
	}
	body := escrowBody{DeviceID: a.id.DeviceID, CommandID: req.CommandID, Volume: req.Volume, ProtectorID: req.ProtectorID,
		KeyID: req.KeyID, EphemeralPublicKey: req.EphemeralPublicKey, Nonce: req.Nonce, Ciphertext: req.Ciphertext}
	if err := a.client.Call(ctx, http.MethodPost, escrowPath, body, &ack, 30*time.Second); err != nil {
		return module.EscrowAck{}, err
	}
	return ack, nil
}

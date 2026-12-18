package guard

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/securityiq/agent/internal/sigkey"
)

// Uninstall tokens and offline codes (AGENT-CONTROL-GUARDRAILS.md A.3).

// TokenDomain separates uninstall-token signatures from every other use of
// the command key.
const TokenDomain = "securityiq-uninstall-token-v1"

// TokenPrefix starts every token string.
const TokenPrefix = "siq-ut1."

// OfflineCodeSaltPrefix and OfflineCodeIterations define the verifier
// PBKDF2-HMAC-SHA256(code, salt = prefix + device_id + "|" + generation).
const (
	OfflineCodeSaltPrefix = "siq-offline-v1|"
	OfflineCodeIterations = 100000
	maxTokenValidity      = 24 * time.Hour
	clockSkew             = 5 * time.Minute
	maxFailures           = 5
	lockout               = time.Hour
)

// Purposes a token may carry.
var Purposes = map[string]bool{"uninstall": true, "stop": true}

// Token is a parsed uninstall token.
type Token struct {
	ID, DeviceID, TenantID, Purpose string
	NotBefore, NotAfter             time.Time
	payload, sig                    []byte
}

// TokenSigningBytes is what the command key signs: length-prefixed fields
// `<decimal byte length>:<bytes>\n` (as commands, WIRE.md), in this order:
// TokenDomain, token id, device id, tenant id, purpose, not_before and
// not_after in Unix seconds. The token's payload is exactly these bytes.
func TokenSigningBytes(id, deviceID, tenantID, purpose string, notBefore, notAfter int64) []byte {
	var b strings.Builder
	for _, f := range []string{TokenDomain, id, deviceID, tenantID, purpose, strconv.FormatInt(notBefore, 10), strconv.FormatInt(notAfter, 10)} {
		b.WriteString(strconv.Itoa(len(f)))
		b.WriteByte(':')
		b.WriteString(f)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// FormatToken builds the token string from a payload and its signature.
func FormatToken(payload, sig []byte) string {
	enc := base64.RawURLEncoding
	return TokenPrefix + enc.EncodeToString(payload) + "." + enc.EncodeToString(sig)
}

// ParseToken decodes a token string. It does not verify the signature.
func ParseToken(s string) (*Token, error) {
	s = strings.TrimSpace(s)
	rest, ok := strings.CutPrefix(s, TokenPrefix)
	if !ok || len(s) > 4096 {
		return nil, errors.New("not a SecurityIQ uninstall token")
	}
	parts := strings.Split(rest, ".")
	if len(parts) != 2 {
		return nil, errors.New("malformed uninstall token")
	}
	enc := base64.RawURLEncoding
	payload, err := enc.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("malformed uninstall token payload")
	}
	sig, err := enc.DecodeString(parts[1])
	if err != nil || len(sig) == 0 {
		return nil, errors.New("malformed uninstall token signature")
	}
	fields, err := splitFields(payload)
	if err != nil || len(fields) != 7 || fields[0] != TokenDomain {
		return nil, errors.New("uninstall token payload is not in the expected form")
	}
	nbf, err1 := strconv.ParseInt(fields[5], 10, 64)
	naf, err2 := strconv.ParseInt(fields[6], 10, 64)
	if err1 != nil || err2 != nil {
		return nil, errors.New("uninstall token has invalid times")
	}
	return &Token{ID: fields[1], DeviceID: fields[2], TenantID: fields[3], Purpose: fields[4],
		NotBefore: time.Unix(nbf, 0).UTC(), NotAfter: time.Unix(naf, 0).UTC(), payload: payload, sig: sig}, nil
}

func splitFields(b []byte) ([]string, error) {
	var out []string
	for len(b) > 0 {
		colon := -1
		for i := 0; i < len(b) && i < 8; i++ {
			if b[i] == ':' {
				colon = i
				break
			}
		}
		if colon <= 0 {
			return nil, errors.New("bad field")
		}
		n, err := strconv.Atoi(string(b[:colon]))
		if err != nil || n < 0 || colon+1+n+1 > len(b) || b[colon+1+n] != '\n' {
			return nil, errors.New("bad field length")
		}
		out = append(out, string(b[colon+1:colon+1+n]))
		b = b[colon+1+n+1:]
		if len(out) > 16 {
			return nil, errors.New("too many fields")
		}
	}
	return out, nil
}

// OfflineCodeVerifier is the hex verifier the server sends in
// SET_UNINSTALL_CODE for a code.
func OfflineCodeVerifier(code, deviceID, generation string) string {
	k, err := pbkdf2.Key(sha256.New, NormalizeCode(code), []byte(OfflineCodeSaltPrefix+deviceID+"|"+generation), OfflineCodeIterations, 32)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(k)
}

// NormalizeCode upper-cases a code and drops dashes and spaces.
func NormalizeCode(code string) string {
	r := strings.NewReplacer("-", "", " ", "")
	return strings.ToUpper(r.Replace(strings.TrimSpace(code)))
}

// AuthorizeInput is one authorize-uninstall attempt.
type AuthorizeInput struct {
	StateRoot string
	DeviceID  string
	TenantID  string
	Enrolled  bool
	// Keys verifies the token (the device's command-key ring).
	Keys    sigkey.Verifier
	Token   string
	Code    string
	Purpose string // uninstall (default) or stop
	Now     time.Time
}

// AuthorizeResult says what happened.
type AuthorizeResult struct {
	Allowed bool
	Reason  string
	Via     string // token, offline_code, not_enrolled, protection_off
	TokenID string
}

// Authorize checks an uninstall token or offline code and, when it is
// valid, records the planned stop and spends the token or code. Every
// refusal is queued as agent_tamper uninstall_refused; success as
// agent_health planned_stop.
func Authorize(in AuthorizeInput) AuthorizeResult {
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	if in.Purpose == "" {
		in.Purpose = "uninstall"
	}
	root := in.StateRoot
	if !Purposes[in.Purpose] {
		return AuthorizeResult{Reason: "purpose must be uninstall or stop"}
	}
	if !in.Enrolled {
		return AuthorizeResult{Allowed: true, Via: "not_enrolled", Reason: "the device never enrolled; nothing to protect"}
	}
	var prot protection
	if err := readJSON(filepath.Join(Dir(root), protectionFile), &prot); err == nil && !prot.Enabled {
		return AuthorizeResult{Allowed: true, Via: "protection_off", Reason: "uninstall protection is off by policy (agentctl.uninstall_protection.enabled: false)"}
	}
	var used usedRecord
	_ = readJSON(filepath.Join(Dir(root), usedFile), &used)
	fail := func(why string) AuthorizeResult {
		used.Failures = append(used.Failures, in.Now.UTC())
		recent := 0
		for _, t := range used.Failures {
			if in.Now.Sub(t) <= lockout {
				recent++
			}
		}
		sev := "medium"
		if recent >= maxFailures {
			used.LockedUntil = in.Now.Add(lockout).UTC()
			sev = "high"
		}
		if len(used.Failures) > 50 {
			used.Failures = used.Failures[len(used.Failures)-50:]
		}
		_ = writeJSON(filepath.Join(Dir(root), usedFile), used)
		_ = QueueRecord(root, Record{Event: "agent_tamper", Kind: "uninstall_refused", Severity: sev, Source: "authorize-uninstall", At: in.Now.UTC(),
			Detail: map[string]interface{}{"reason": why, "purpose": in.Purpose, "recent_failures": recent}})
		return AuthorizeResult{Reason: why}
	}
	if in.Now.Before(used.LockedUntil) {
		return fail("too many failed attempts; locked until " + used.LockedUntil.Format(time.RFC3339))
	}
	switch {
	case strings.TrimSpace(in.Token) != "":
		t, err := ParseToken(in.Token)
		if err != nil {
			return fail(err.Error())
		}
		if !sigkey.Usable(in.Keys) || !in.Keys.Verify(t.payload, t.sig) {
			return fail("the token's signature does not verify with this device's command key")
		}
		if t.DeviceID != in.DeviceID {
			return fail("the token is for device " + t.DeviceID + ", not this device")
		}
		if in.TenantID != "" && t.TenantID != in.TenantID {
			return fail("the token is for another tenant")
		}
		if t.Purpose != in.Purpose && !(t.Purpose == "uninstall" && in.Purpose == "stop") {
			return fail(fmt.Sprintf("the token allows %s, not %s", t.Purpose, in.Purpose))
		}
		if t.NotAfter.Sub(t.NotBefore) > maxTokenValidity || !t.NotAfter.After(t.NotBefore) {
			return fail("the token's validity window is not allowed")
		}
		if in.Now.Before(t.NotBefore.Add(-clockSkew)) || in.Now.After(t.NotAfter.Add(clockSkew)) {
			return fail("the token is not valid now (valid " + t.NotBefore.Format(time.RFC3339) + " to " + t.NotAfter.Format(time.RFC3339) + ")")
		}
		for _, id := range used.Tokens {
			if id == t.ID {
				return fail("the token was already used")
			}
		}
		used.Tokens = append(used.Tokens, t.ID)
		if len(used.Tokens) > 200 {
			used.Tokens = used.Tokens[len(used.Tokens)-200:]
		}
		used.Failures = nil
		if err := writeJSON(filepath.Join(Dir(root), usedFile), used); err != nil {
			return AuthorizeResult{Reason: "cannot record the token as used: " + err.Error()}
		}
		until := t.NotAfter
		_ = WritePlannedStop(root, PlannedStop{Purpose: in.Purpose, TokenID: t.ID, Until: until, At: in.Now.UTC()})
		_ = QueueRecord(root, Record{Event: "agent_health", Kind: "planned_stop", Severity: "info", Source: "authorize-uninstall", At: in.Now.UTC(),
			Detail: map[string]interface{}{"purpose": in.Purpose, "token_id": t.ID, "until": until.Format(time.RFC3339), "via": "token"}})
		return AuthorizeResult{Allowed: true, Via: "token", TokenID: t.ID, Reason: "token " + t.ID + " accepted"}
	case strings.TrimSpace(in.Code) != "":
		var cv codeVerifier
		if err := readJSON(filepath.Join(Dir(root), codeFile), &cv); err != nil || cv.Verifier == "" {
			return fail("no offline code is set on this device")
		}
		for _, g := range used.SpentCodes {
			if g == cv.Generation {
				return fail("the offline code of generation " + cv.Generation + " was already used")
			}
		}
		got := OfflineCodeVerifier(in.Code, in.DeviceID, cv.Generation)
		if subtle.ConstantTimeCompare([]byte(got), []byte(strings.ToLower(cv.Verifier))) != 1 {
			return fail("wrong offline code")
		}
		used.SpentCodes = append(used.SpentCodes, cv.Generation)
		used.Failures = nil
		if err := writeJSON(filepath.Join(Dir(root), usedFile), used); err != nil {
			return AuthorizeResult{Reason: "cannot record the code as used: " + err.Error()}
		}
		until := in.Now.Add(4 * time.Hour).UTC()
		_ = WritePlannedStop(root, PlannedStop{Purpose: in.Purpose, TokenID: "offline-" + cv.Generation, Until: until, At: in.Now.UTC()})
		_ = QueueRecord(root, Record{Event: "agent_health", Kind: "planned_stop", Severity: "info", Source: "authorize-uninstall", At: in.Now.UTC(),
			Detail: map[string]interface{}{"purpose": in.Purpose, "token_id": "offline-" + cv.Generation, "until": until.Format(time.RFC3339), "via": "offline_code"}})
		return AuthorizeResult{Allowed: true, Via: "offline_code", TokenID: "offline-" + cv.Generation, Reason: "offline code accepted"}
	default:
		return fail("uninstall protection is on: an uninstall token (--token-file) or offline code (--offline-code) is required")
	}
}

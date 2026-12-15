package assistrelay

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/assistwire"
)

func doc(now time.Time, sessions ...assistwire.RelaySession) *assistwire.RelayDocument {
	return &assistwire.RelayDocument{Format: assistwire.RelayFormat, GatewayID: "gw-1", Version: "1", IssuedAt: now.Unix(),
		ExpiresAt: now.Add(2 * time.Minute).Unix(), Sessions: sessions}
}

func TestStaleDocumentKnowsNoSession(t *testing.T) {
	now := time.Unix(1765195200, 0)
	r := &Relay{GatewayID: "gw-1", Now: func() time.Time { return now }}
	tok := strings.Repeat("t", 64)
	sum := sha256.Sum256([]byte(tok))
	r.SetDocument(doc(now, assistwire.RelaySession{SessionID: "s1", DeviceID: "D", CertSHA256: []string{strings.Repeat("a", 64)},
		EndsAt: now.Add(time.Hour).Unix(), ViewerTokenSHA256: hex.EncodeToString(sum[:])}))
	if _, ok := r.lookup("s1"); !ok {
		t.Fatal("fresh document: session unknown")
	}
	view := func(token string) int {
		req := httptest.NewRequest(http.MethodGet, assistwire.ViewPath+"?session=s1", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		r.ViewHandler().ServeHTTP(rec, req)
		return rec.Code
	}
	if c := view(tok); c != 200 {
		t.Fatalf("right token: %d", c)
	}
	for _, bad := range []string{"", "short", strings.Repeat("u", 64)} {
		if c := view(bad); c != http.StatusForbidden {
			t.Fatalf("token %q: %d", bad, c)
		}
	}
	now = now.Add(3 * time.Minute)
	if _, ok := r.lookup("s1"); ok {
		t.Fatal("stale document still names the session (must fail closed)")
	}
	if c := view(tok); c != http.StatusForbidden {
		t.Fatalf("stale document, viewer: %d", c)
	}
}

func TestStreamNeedsMTLSAndHTTP2(t *testing.T) {
	r := &Relay{GatewayID: "gw-1"}
	req := httptest.NewRequest(http.MethodPost, assistwire.StreamPath, nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("plain request: %d", rec.Code)
	}
}

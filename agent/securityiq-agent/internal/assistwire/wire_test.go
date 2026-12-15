package assistwire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/securityiq/agent/internal/sigkey"
)

func TestFramingRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	for _, m := range []struct {
		typ byte
		p   []byte
	}{{MsgConsent, []byte(ConsentAccepted)}, {MsgFrameEnd, EncodeFrameEnd(7)}, {MsgEnd, nil}} {
		if err := WriteMsg(&buf, m.typ, m.p); err != nil {
			t.Fatal(err)
		}
	}
	typ, p, err := ReadMsg(&buf, 0)
	if err != nil || typ != MsgConsent || string(p) != ConsentAccepted {
		t.Fatalf("%c %q %v", typ, p, err)
	}
	typ, p, _ = ReadMsg(&buf, 0)
	if seq, err := DecodeFrameEnd(p); typ != MsgFrameEnd || err != nil || seq != 7 {
		t.Fatalf("frame end %d %v", seq, err)
	}
	if typ, p, err = ReadMsg(&buf, 0); typ != MsgEnd || len(p) != 0 || err != nil {
		t.Fatalf("end %v", err)
	}
	if _, _, err := ReadMsg(&buf, 0); err != io.EOF {
		t.Fatalf("want EOF, got %v", err)
	}
	// Over the limit: refused before allocating.
	var big bytes.Buffer
	_ = WriteMsg(&big, MsgTile, make([]byte, 100))
	if _, _, err := ReadMsg(&big, 10); err != ErrTooLarge {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	// Truncated payload.
	var trunc bytes.Buffer
	_ = WriteMsg(&trunc, MsgTile, make([]byte, 100))
	if _, _, err := ReadMsg(bytes.NewReader(trunc.Bytes()[:50]), 0); err != io.ErrUnexpectedEOF {
		t.Fatalf("want ErrUnexpectedEOF, got %v", err)
	}
}

func screen(w, h int, c color.RGBA) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for i := 0; i < len(img.Pix); i += 4 {
		img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3] = c.R, c.G, c.B, c.A
	}
	return img
}

func TestTilerSendsOnlyChangedCells(t *testing.T) {
	tl := NewTiler()
	a := screen(300, 200, color.RGBA{10, 20, 30, 255})
	tiles, seq, err := tl.Frame(a)
	if err != nil || seq != 1 {
		t.Fatal(err)
	}
	if len(tiles) != 3*2 { // 300x200 is 3x2 cells of 128 (last ones partial)
		t.Fatalf("first frame: %d tiles", len(tiles))
	}
	for _, tile := range tiles {
		h, img, err := DecodeTile(tile.Payload())
		if err != nil || len(img) == 0 || h.Seq != 1 || h.ScreenW != 300 || h.ScreenH != 200 {
			t.Fatalf("tile %+v: %v", h, err)
		}
	}
	// Same screen: nothing.
	b := screen(300, 200, color.RGBA{10, 20, 30, 255})
	if tiles, _, _ := tl.Frame(b); len(tiles) != 0 {
		t.Fatalf("unchanged frame sent %d tiles", len(tiles))
	}
	// One pixel in the last cell changes: one partial tile.
	c := screen(300, 200, color.RGBA{10, 20, 30, 255})
	c.SetRGBA(299, 199, color.RGBA{255, 0, 0, 255})
	tiles, seq, _ = tl.Frame(c)
	if len(tiles) != 1 || seq != 3 {
		t.Fatalf("one change: %d tiles seq %d", len(tiles), seq)
	}
	if h := tiles[0].Header; h.X != 256 || h.Y != 128 || h.W != 44 || h.H != 72 {
		t.Fatalf("changed tile %+v", h)
	}
	// Size change: everything again.
	if tiles, _, _ := tl.Frame(screen(128, 128, color.RGBA{})); len(tiles) != 1 {
		t.Fatalf("resize: %d tiles", len(tiles))
	}
}

func TestDecodeTileRefusesBadTiles(t *testing.T) {
	tl := NewTiler()
	tiles, _, _ := tl.Frame(screen(256, 256, color.RGBA{1, 2, 3, 255}))
	good := tiles[3]
	if _, _, err := DecodeTile(good.Payload()); err != nil {
		t.Fatal(err)
	}
	mut := func(f func(h *TileHeader)) []byte {
		h := good.Header
		f(&h)
		return EncodeTile(h, good.PNG)
	}
	for name, p := range map[string][]byte{
		"short":          {1, 2, 3},
		"outside screen": mut(func(h *TileHeader) { h.ScreenW = 200 }),
		"off grid":       mut(func(h *TileHeader) { h.X = 5 }),
		"too big":        mut(func(h *TileHeader) { h.W = 129 }),
		"size mismatch":  mut(func(h *TileHeader) { h.W = 64 }),
		"zero screen":    mut(func(h *TileHeader) { h.ScreenH = 0 }),
		"not png":        EncodeTile(good.Header, []byte("<script>alert(1)</script>")),
	} {
		if _, _, err := DecodeTile(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPromptSaysViewOnly(t *testing.T) {
	txt := Prompt{Technician: "pilot-admin@securityiq.dev", Reason: "Outlook crashes", Ticket: "INC1", EndsAt: 1765195200}.Text()
	for _, want := range []string{"pilot-admin@securityiq.dev", "VIEW", "cannot control", "Outlook crashes", "INC1", "Stop sharing", "choose No"} {
		if !strings.Contains(txt, want) {
			t.Errorf("prompt lacks %q:\n%s", want, txt)
		}
	}
}

// Golden vector, also pinned by the control plane (assist/assist-wire.spec.ts).
func TestRelaySigningBytesGolden(t *testing.T) {
	got := string(RelaySigningBytes("gw-1", "7", 1765195200, 1765195320, []byte(`{"format":"securityiq.assist-relay/v1"}`)))
	want := "26:securityiq-assist-relay-v1\n4:gw-1\n1:7\n10:1765195200\n10:1765195320\n" +
		"64:" + sha(`{"format":"securityiq.assist-relay/v1"}`) + "\n"
	if got != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
	if want != GoldenRelaySigningBytes {
		t.Fatalf("golden constant drifted: %q", want)
	}
}

func signRelay(t *testing.T, priv ed25519.PrivateKey, d RelayDocument) RelayEnvelope {
	t.Helper()
	doc, _ := json.Marshal(d)
	sig := ed25519.Sign(priv, RelaySigningBytes(d.GatewayID, d.Version, d.IssuedAt, d.ExpiresAt, doc))
	return RelayEnvelope{Document: doc, Signature: sig, Version: d.Version, IssuedAt: d.IssuedAt, ExpiresAt: d.ExpiresAt}
}

func TestVerifyRelay(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := sigkey.FromEd25519(pub)
	now := time.Unix(1765195200, 0)
	sess := RelaySession{SessionID: "s1", DeviceID: "DEV-1", CertSHA256: []string{strings.Repeat("a", 64)}, Technician: "t@x.example",
		EndsAt: now.Add(time.Hour).Unix(), ViewerTokenSHA256: strings.Repeat("b", 64)}
	doc := RelayDocument{Format: RelayFormat, GatewayID: "gw-1", Version: "3", IssuedAt: now.Unix(), ExpiresAt: now.Add(2 * time.Minute).Unix(),
		Sessions: []RelaySession{sess}}
	env := signRelay(t, priv, doc)
	d, err := VerifyRelay(env, key, "gw-1", now)
	if err != nil || len(d.Sessions) != 1 {
		t.Fatalf("%v", err)
	}
	if _, err := VerifyRelay(env, key, "gw-2", now); err == nil {
		t.Error("another gateway's document accepted")
	}
	if _, err := VerifyRelay(env, key, "gw-1", now.Add(3*time.Minute)); err == nil {
		t.Error("expired document accepted")
	}
	if _, err := VerifyRelay(env, sigkey.PublicKey{}, "gw-1", now); err == nil {
		t.Error("no key: accepted")
	}
	tampered := env
	tampered.Document = bytes.Replace(env.Document, []byte("DEV-1"), []byte("DEV-2"), 1)
	if _, err := VerifyRelay(tampered, key, "gw-1", now); err == nil {
		t.Error("tampered document accepted")
	}
	long := doc
	long.ExpiresAt = now.Add(time.Hour).Unix()
	if _, err := VerifyRelay(signRelay(t, priv, long), key, "gw-1", now); err == nil {
		t.Error("an hour-long document accepted")
	}
	bad := doc
	bad.Sessions = []RelaySession{sess, sess}
	if _, err := VerifyRelay(signRelay(t, priv, bad), key, "gw-1", now); err == nil {
		t.Error("duplicate session accepted")
	}
	noCert := doc
	s2 := sess
	s2.CertSHA256 = nil
	noCert.Sessions = []RelaySession{s2}
	if _, err := VerifyRelay(signRelay(t, priv, noCert), key, "gw-1", now); err == nil {
		t.Error("session without device certificate accepted")
	}
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

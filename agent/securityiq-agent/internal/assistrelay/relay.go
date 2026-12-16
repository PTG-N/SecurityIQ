// Package assistrelay is the remote-assistance relay inside the access
// gateway (decision 14, batch D2; docs/agent/REMOTE-ASSISTANCE.md). Devices
// dial it outbound (the gateway's mTLS HTTP/2 listener, the same pinned
// certificate as private access) and stream screen tiles of one session;
// the control plane fetches the latest tiles on a separate TLS listener
// with the session's viewer token. Which sessions exist comes only from the
// command-key-signed relay document the gateway polls; a stale document
// drops every session (fail closed).
//
// Frames live in memory only: the latest tile of each screen cell of a
// running session. They are dropped when the session ends.
package assistrelay

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securityiq/agent/internal/assistwire"
)

// Session states the relay reports.
const (
	StateWaiting   = "waiting"   // in the document, no stream yet
	StateStreaming = "streaming" // the device's stream is open
	StateEnded     = "ended"     // the stream ended; never reopened
)

// Relay is the assist relay of one gateway.
type Relay struct {
	GatewayID string
	Log       *log.Logger
	Now       func() time.Time
	// MaxSessionBytes caps one session's stream (default 4 GiB).
	MaxSessionBytes int64

	doc      atomic.Pointer[assistwire.RelayDocument]
	mu       sync.Mutex
	sessions map[string]*session
}

type session struct {
	id, deviceID string
	tokenSHA     []byte
	state        string
	endReason    string
	startedAt    time.Time
	endedAt      time.Time
	width        int
	height       int
	seq          uint64 // changes counter (per stored tile)
	frames       int64
	bytes        int64
	tiles        map[[2]uint16]*tile
	fetches      int64
	cancel       context.CancelFunc
	revoked      string
}

type tile struct {
	h   assistwire.TileHeader
	png []byte
	seq uint64
}

func (r *Relay) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Relay) logf(format string, args ...interface{}) {
	if r.Log != nil {
		r.Log.Printf(format, args...)
	}
}

// SetDocument installs a verified relay document and re-checks every
// open stream.
func (r *Relay) SetDocument(d *assistwire.RelayDocument) {
	r.doc.Store(d)
	r.Recheck()
}

func (r *Relay) lookup(id string) (assistwire.RelaySession, bool) {
	d := r.doc.Load()
	if d == nil || r.now().Unix() >= d.ExpiresAt {
		return assistwire.RelaySession{}, false
	}
	for _, s := range d.Sessions {
		if s.SessionID == id {
			return s, true
		}
	}
	return assistwire.RelaySession{}, false
}

// Recheck ends every open stream whose session left the document, passed
// its ends_at, or whose document went stale; and forgets ended sessions
// after a day (their ids still cannot reopen: ends_at is at most 4 h).
func (r *Relay) Recheck() {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, s := range r.sessions {
		if s.state == StateStreaming {
			rs, ok := r.lookup(id)
			switch {
			case !ok:
				r.revoke(s, "removed")
			case now.Unix() >= rs.EndsAt:
				r.revoke(s, assistwire.EndExpired)
			}
		}
		if s.state == StateEnded && now.Sub(s.endedAt) > 24*time.Hour {
			delete(r.sessions, id)
		}
	}
}

func (r *Relay) revoke(s *session, why string) {
	if s.revoked == "" {
		s.revoked = why
	}
	if s.cancel != nil {
		s.cancel()
	}
}

// SessionStats is what the relay reports to the control plane per session.
type SessionStats struct {
	State     string `json:"state"`
	EndReason string `json:"end_reason,omitempty"`
	StartedAt string `json:"started_at,omitempty"`
	EndedAt   string `json:"ended_at,omitempty"`
	Frames    int64  `json:"frames"`
	Bytes     int64  `json:"bytes"`
	Fetches   int64  `json:"viewer_fetches"`
}

// Stats returns every known session's counters.
func (r *Relay) Stats() map[string]SessionStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]SessionStats{}
	for id, s := range r.sessions {
		st := SessionStats{State: s.state, EndReason: s.endReason, Frames: s.frames, Bytes: s.bytes, Fetches: s.fetches}
		if !s.startedAt.IsZero() {
			st.StartedAt = s.startedAt.UTC().Format(time.RFC3339)
		}
		if !s.endedAt.IsZero() {
			st.EndedAt = s.endedAt.UTC().Format(time.RFC3339)
		}
		out[id] = st
	}
	return out
}

// ServeHTTP handles POST /v1/assist/stream from a device on the gateway's
// mTLS listener (the listener already verified the tenant device CA).
func (r *Relay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path != assistwire.StreamPath || req.Method != http.MethodPost {
		http.NotFound(w, req)
		return
	}
	if req.ProtoMajor != 2 || req.TLS == nil || len(req.TLS.PeerCertificates) == 0 {
		http.Error(w, "HTTP/2 over mTLS only", http.StatusBadRequest)
		return
	}
	leaf := req.TLS.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	certSHA := hex.EncodeToString(sum[:])
	deviceID := leaf.Subject.CommonName
	id := req.Header.Get(assistwire.HeaderSession)
	rs, ok := r.lookup(id)
	refuse := func(code int, why string) {
		r.logf("assist stream for session %q from %s refused: %s", id, deviceID, why)
		http.Error(w, why, code)
	}
	switch {
	case !assistwire.ValidSessionID(id) || !ok:
		refuse(http.StatusForbidden, "unknown session")
		return
	case rs.DeviceID != deviceID || !contains(rs.CertSHA256, certSHA):
		refuse(http.StatusForbidden, "this device is not the session's device")
		return
	case r.now().Unix() >= rs.EndsAt:
		refuse(http.StatusForbidden, "session has ended")
		return
	}
	tokenSHA, _ := hex.DecodeString(rs.ViewerTokenSHA256)
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	r.mu.Lock()
	if r.sessions == nil {
		r.sessions = map[string]*session{}
	}
	if old, seen := r.sessions[id]; seen && old.state != StateWaiting {
		r.mu.Unlock()
		refuse(http.StatusConflict, "session already streamed (single use)")
		return
	}
	s := &session{id: id, deviceID: deviceID, tokenSHA: tokenSHA, state: StateStreaming, startedAt: r.now(),
		tiles: map[[2]uint16]*tile{}, cancel: cancel}
	r.sessions[id] = s
	r.mu.Unlock()
	r.logf("assist session %s: device %s streaming (technician %s)", id, deviceID, rs.Technician)

	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	_ = rc.Flush()

	maxBytes := r.MaxSessionBytes
	if maxBytes <= 0 {
		maxBytes = 4 << 30
	}
	reason := assistwire.EndRelayClosed
	msgs := make(chan error, 1)
	go func() {
		for {
			typ, p, err := assistwire.ReadMsg(req.Body, assistwire.MaxTilePNG+64)
			if err != nil {
				msgs <- err
				return
			}
			if err := r.accept(s, typ, p, maxBytes); err != nil {
				msgs <- err
				return
			}
		}
	}()
	select {
	case err := <-msgs:
		var end endErr
		switch {
		case errors.As(err, &end):
			reason = string(end)
		case errors.Is(err, io.EOF):
			reason = assistwire.EndRelayClosed
		default:
			reason = assistwire.EndError
			r.logf("assist session %s: %v", id, err)
		}
	case <-ctx.Done():
	}
	r.mu.Lock()
	if s.revoked != "" {
		reason = s.revoked
	}
	s.state, s.endReason, s.endedAt = StateEnded, reason, r.now()
	s.tiles = nil // frames are not kept after the session
	frames := s.frames
	revoked := s.revoked != ""
	r.mu.Unlock()
	r.logf("assist session %s ended: %s after %d frames", id, reason, frames)
	if revoked {
		panic(http.ErrAbortHandler) // RST_STREAM: the device sees the end at once
	}
}

type endErr string

func (e endErr) Error() string { return "ended: " + string(e) }

var knownEnd = map[string]bool{
	assistwire.EndUserStop: true, assistwire.EndTechnician: true, assistwire.EndExpired: true,
	assistwire.EndRelayClosed: true, assistwire.EndPolicyDisabled: true, assistwire.EndAgentStop: true,
	assistwire.EndHelperExited: true, assistwire.EndError: true,
}

func (r *Relay) accept(s *session, typ byte, p []byte, maxBytes int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	s.bytes += int64(len(p) + 5)
	if s.bytes > maxBytes {
		return errors.New("session byte limit reached")
	}
	switch typ {
	case assistwire.MsgTile:
		h, img, err := assistwire.DecodeTile(p)
		if err != nil {
			return err
		}
		if s.width != int(h.ScreenW) || s.height != int(h.ScreenH) {
			// Screen size changed: old cells no longer apply.
			s.width, s.height = int(h.ScreenW), int(h.ScreenH)
			s.tiles = map[[2]uint16]*tile{}
		}
		s.seq++
		s.tiles[[2]uint16{h.X, h.Y}] = &tile{h: h, png: img, seq: s.seq}
	case assistwire.MsgFrameEnd:
		if _, err := assistwire.DecodeFrameEnd(p); err != nil {
			return err
		}
		s.frames++
	case assistwire.MsgEnd:
		reason := string(p)
		if !knownEnd[reason] {
			reason = assistwire.EndError
		}
		return endErr(reason)
	default:
		return errors.New("unexpected message type")
	}
	return nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ViewTile is one tile in a view answer.
type ViewTile struct {
	X   int    `json:"x"`
	Y   int    `json:"y"`
	W   int    `json:"w"`
	H   int    `json:"h"`
	Seq uint64 `json:"seq"`
	PNG string `json:"png"` // base64
}

// View is the answer of GET /v1/assist/view.
type View struct {
	SessionID string     `json:"session_id"`
	State     string     `json:"state"`
	EndReason string     `json:"end_reason,omitempty"`
	Width     int        `json:"width"`
	Height    int        `json:"height"`
	Seq       uint64     `json:"seq"`
	Frames    int64      `json:"frames"`
	Tiles     []ViewTile `json:"tiles"`
}

// ViewHandler serves GET /v1/assist/view?session=<id>&after=<seq> with
// `Authorization: Bearer <viewer token>`: the tiles changed after seq
// (all of them for after=0). The token's SHA-256 must equal the one in the
// signed document; it is compared in constant time.
func (r *Relay) ViewHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != assistwire.ViewPath || req.Method != http.MethodGet {
			http.NotFound(w, req)
			return
		}
		id := req.URL.Query().Get("session")
		after, _ := strconv.ParseUint(req.URL.Query().Get("after"), 10, 64)
		tok, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
		if !ok || len(tok) < 32 || len(tok) > 256 || !assistwire.ValidSessionID(id) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		sum := sha256.Sum256([]byte(tok))
		var want []byte
		r.mu.Lock()
		s := r.sessions[id]
		if s != nil {
			want = s.tokenSHA
		}
		r.mu.Unlock()
		if s == nil {
			// Not streamed yet: the document still names the token.
			if rs, ok := r.lookup(id); ok {
				want, _ = hex.DecodeString(rs.ViewerTokenSHA256)
			}
		}
		if len(want) != sha256.Size || subtle.ConstantTimeCompare(sum[:], want) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		v := View{SessionID: id, State: StateWaiting, Tiles: []ViewTile{}}
		r.mu.Lock()
		if s != nil {
			s.fetches++
			v.State, v.EndReason, v.Width, v.Height, v.Seq, v.Frames = s.state, s.endReason, s.width, s.height, s.seq, s.frames
			for _, t := range s.tiles {
				if t.seq > after {
					v.Tiles = append(v.Tiles, ViewTile{X: int(t.h.X), Y: int(t.h.Y), W: int(t.h.W), H: int(t.h.H), Seq: t.seq,
						PNG: base64.StdEncoding.EncodeToString(t.png)})
				}
			}
		}
		r.mu.Unlock()
		sort.Slice(v.Tiles, func(i, j int) bool { return v.Tiles[i].Seq < v.Tiles[j].Seq })
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(v)
	})
}

// ServeViewer serves the viewer listener: TLS 1.3 with the gateway's own
// certificate (the control plane pins it), no client certificate (the
// viewer token authenticates), HTTP/1.1 or h2.
func (r *Relay) ServeViewer(ctx context.Context, l net.Listener, cert tls.Certificate) error {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}}
	srv := &http.Server{Handler: r.ViewHandler(), TLSConfig: cfg, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, ErrorLog: r.Log,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	err := srv.Serve(tls.NewListener(l, cfg))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

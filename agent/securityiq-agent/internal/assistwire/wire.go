// Package assistwire is the wire format of view-only remote assistance
// (decision 14, batch D2; docs/agent/REMOTE-ASSISTANCE.md), shared by the
// agent's assist module, its user-session helper and the relay in the
// access gateway:
//
//   - framed messages (a 4-byte big-endian payload length, one type byte,
//     the payload) on the helper's pipes and on the device's HTTP/2 stream
//     to the relay;
//   - screen tiles: a 16-byte header and a PNG of one changed 128x128
//     cell of the screen;
//   - the command-key-signed relay document that tells a relay which
//     sessions it may carry.
//
// Nothing here can carry input, a file or a command: the only payloads
// are tiles, frame boundaries, a consent answer, an end reason and the
// prompt the helper shows.
package assistwire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
)

// Message types. Device -> relay: Tile, FrameEnd, End. Service -> helper:
// Prompt, Show, Capture, End. Helper -> service: Consent, Tile, FrameEnd,
// Stopped.
const (
	MsgPrompt   byte = 'P' // JSON Prompt; the helper shows the consent prompt
	MsgConsent  byte = 'C' // outcome: accepted | declined | timeout | error
	MsgShow     byte = 'G' // show the indicator (after accepted)
	MsgCapture  byte = 'R' // capture one frame now
	MsgTile     byte = 'T' // TileHeader + PNG
	MsgFrameEnd byte = 'F' // 4-byte frame sequence: the frame's tiles are complete
	MsgStopped  byte = 'S' // the user stopped sharing (reason text)
	MsgEnd      byte = 'E' // the session ends (reason text)
)

// MaxMessage bounds one message's payload (a tile PNG is far smaller).
const MaxMessage = 8 << 20

// MaxTilePNG bounds one tile's PNG.
const MaxTilePNG = 1 << 20

// TileSize is the edge of a screen cell in pixels.
const TileSize = 128

// MaxScreen bounds the virtual screen in each dimension.
const MaxScreen = 16384

// ErrTooLarge is returned for a message over the limit.
var ErrTooLarge = errors.New("assistwire: message too large")

// WriteMsg writes one framed message.
func WriteMsg(w io.Writer, typ byte, payload []byte) error {
	if len(payload) > MaxMessage {
		return ErrTooLarge
	}
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[:4], uint32(len(payload)))
	hdr[4] = typ
	// One write when small, so concurrent writers holding a lock produce
	// whole messages and a pipe sees fewer syscalls.
	buf := make([]byte, 0, 5+len(payload))
	buf = append(buf, hdr[:]...)
	buf = append(buf, payload...)
	_, err := w.Write(buf)
	return err
}

// ReadMsg reads one framed message of at most max payload bytes (0 means
// MaxMessage).
func ReadMsg(r io.Reader, max int) (byte, []byte, error) {
	if max <= 0 || max > MaxMessage {
		max = MaxMessage
	}
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	if n > uint32(max) {
		return 0, nil, ErrTooLarge
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return hdr[4], p, nil
}

// TileHeader places one tile on the virtual screen.
type TileHeader struct {
	Seq           uint32 // frame sequence the tile belongs to
	ScreenW       uint16
	ScreenH       uint16
	X, Y, W, H    uint16
	PNGByteLength int // derived, not encoded
}

const tileHeaderLen = 16

// EncodeTile is the MsgTile payload.
func EncodeTile(h TileHeader, pngBytes []byte) []byte {
	b := make([]byte, tileHeaderLen, tileHeaderLen+len(pngBytes))
	binary.BigEndian.PutUint32(b[0:], h.Seq)
	binary.BigEndian.PutUint16(b[4:], h.ScreenW)
	binary.BigEndian.PutUint16(b[6:], h.ScreenH)
	binary.BigEndian.PutUint16(b[8:], h.X)
	binary.BigEndian.PutUint16(b[10:], h.Y)
	binary.BigEndian.PutUint16(b[12:], h.W)
	binary.BigEndian.PutUint16(b[14:], h.H)
	return append(b, pngBytes...)
}

// DecodeTile parses and checks a MsgTile payload: the tile lies inside the
// screen, is at most one cell, and its PNG has exactly its size. The PNG
// pixels themselves are not decoded (the viewer draws them).
func DecodeTile(p []byte) (TileHeader, []byte, error) {
	var h TileHeader
	if len(p) <= tileHeaderLen {
		return h, nil, errors.New("tile: too short")
	}
	h.Seq = binary.BigEndian.Uint32(p[0:])
	h.ScreenW = binary.BigEndian.Uint16(p[4:])
	h.ScreenH = binary.BigEndian.Uint16(p[6:])
	h.X = binary.BigEndian.Uint16(p[8:])
	h.Y = binary.BigEndian.Uint16(p[10:])
	h.W = binary.BigEndian.Uint16(p[12:])
	h.H = binary.BigEndian.Uint16(p[14:])
	img := p[tileHeaderLen:]
	h.PNGByteLength = len(img)
	switch {
	case h.ScreenW == 0 || h.ScreenH == 0 || h.ScreenW > MaxScreen || h.ScreenH > MaxScreen:
		return h, nil, errors.New("tile: bad screen size")
	case h.W == 0 || h.H == 0 || h.W > TileSize || h.H > TileSize:
		return h, nil, errors.New("tile: bad tile size")
	case h.X%TileSize != 0 || h.Y%TileSize != 0:
		return h, nil, errors.New("tile: not on the grid")
	case int(h.X)+int(h.W) > int(h.ScreenW) || int(h.Y)+int(h.H) > int(h.ScreenH):
		return h, nil, errors.New("tile: outside the screen")
	case len(img) > MaxTilePNG:
		return h, nil, errors.New("tile: PNG too large")
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(img))
	if err != nil {
		return h, nil, fmt.Errorf("tile: %w", err)
	}
	if cfg.Width != int(h.W) || cfg.Height != int(h.H) {
		return h, nil, fmt.Errorf("tile: PNG is %dx%d, header says %dx%d", cfg.Width, cfg.Height, h.W, h.H)
	}
	return h, img, nil
}

// EncodeFrameEnd is the MsgFrameEnd payload.
func EncodeFrameEnd(seq uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], seq)
	return b[:]
}

// DecodeFrameEnd parses a MsgFrameEnd payload.
func DecodeFrameEnd(p []byte) (uint32, error) {
	if len(p) != 4 {
		return 0, errors.New("frame end: bad length")
	}
	return binary.BigEndian.Uint32(p), nil
}

// Tile is one encoded changed cell.
type Tile struct {
	Header TileHeader
	PNG    []byte
}

// Payload is the MsgTile payload of t.
func (t Tile) Payload() []byte { return EncodeTile(t.Header, t.PNG) }

// Tiler turns successive screen images into the PNG tiles that changed.
type Tiler struct {
	prev *image.RGBA
	seq  uint32
	enc  png.Encoder
}

// NewTiler returns a tiler that favours speed over size.
func NewTiler() *Tiler { return &Tiler{enc: png.Encoder{CompressionLevel: png.BestSpeed}} }

// Seq is the sequence number of the last frame.
func (t *Tiler) Seq() uint32 { return t.seq }

// Frame returns the tiles of img that differ from the previous frame (all
// of them for the first frame or after a size change) and the frame's
// sequence number. img is kept as the reference; the caller must not
// modify it afterwards.
func (t *Tiler) Frame(img *image.RGBA) ([]Tile, uint32, error) {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 || w > MaxScreen || h > MaxScreen {
		return nil, 0, fmt.Errorf("screen %dx%d out of range", w, h)
	}
	if b.Min != (image.Point{}) {
		return nil, 0, errors.New("screen image must start at 0,0")
	}
	all := t.prev == nil || t.prev.Bounds() != b
	t.seq++
	var out []Tile
	for y := 0; y < h; y += TileSize {
		for x := 0; x < w; x += TileSize {
			r := image.Rect(x, y, min(x+TileSize, w), min(y+TileSize, h))
			if !all && sameRect(img, t.prev, r) {
				continue
			}
			var buf bytes.Buffer
			sub := img.SubImage(r).(*image.RGBA)
			// Re-base the tile at 0,0 so the PNG is exactly the cell.
			cell := &image.RGBA{Pix: sub.Pix, Stride: sub.Stride, Rect: image.Rect(0, 0, r.Dx(), r.Dy())}
			if err := t.enc.Encode(&buf, cell); err != nil {
				return nil, 0, err
			}
			out = append(out, Tile{Header: TileHeader{Seq: t.seq, ScreenW: uint16(w), ScreenH: uint16(h),
				X: uint16(x), Y: uint16(y), W: uint16(r.Dx()), H: uint16(r.Dy())}, PNG: buf.Bytes()})
		}
	}
	t.prev = img
	return out, t.seq, nil
}

func sameRect(a, b *image.RGBA, r image.Rectangle) bool {
	for y := r.Min.Y; y < r.Max.Y; y++ {
		ia := a.PixOffset(r.Min.X, y)
		ib := b.PixOffset(r.Min.X, y)
		n := r.Dx() * 4
		if !bytes.Equal(a.Pix[ia:ia+n], b.Pix[ib:ib+n]) {
			return false
		}
	}
	return true
}

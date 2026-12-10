//go:build linux

// Fuzz harnesses (security review 2) for the Linux sensor parsers. Copy into
// internal/sensors/linux/ of a TEMPORARY tree, one -fuzz target at a time:
//
//	go test -run XXX -fuzz FuzzDecodeProcEvents -fuzztime 60s ./internal/sensors/linux/
package linux

import (
	"bufio"
	"bytes"
	"testing"

	"github.com/securityiq/agent/internal/module/moduletest"
)

func FuzzDecodeProcEvents(f *testing.F) {
	f.Add(make([]byte, 16+20+16+16))
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = decodeProcEvents(b, nil)
	})
}

func FuzzParseInetDiag(f *testing.F) {
	f.Add(make([]byte, 16+72), uint32(0))
	f.Fuzz(func(t *testing.T, b []byte, seq uint32) {
		_, _, _ = parseInetDiag(b, "tcp", seq, nil)
	})
}

func FuzzParseUtmp(f *testing.F) {
	f.Add(make([]byte, utmpSize*2))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, r := range parseUtmpRecords(b) {
			_ = r
		}
	})
}

func FuzzVarlink(f *testing.F) {
	f.Add([]byte(`{"parameters":{"ready":true,"state":"success","question":[{"class":1,"type":1,"name":"example.com"}],"answer":[{"rr":{"key":{"class":1,"type":1,"name":"example.com"},"address":[1,2,3,4]},"ifindex":2}]},"continues":true}` + "\x00"))
	s := NewDNSSensor(&moduletest.Runtime{}, "telemetry", DNSConfig{SocketPath: "/nonexistent"})
	f.Fuzz(func(t *testing.T, b []byte) {
		msg, err := readVarlink(bufio.NewReader(bytes.NewReader(b)))
		if err != nil {
			return
		}
		r, err := parseVarlinkReply(msg)
		if err != nil {
			return
		}
		if ev, ok := s.event(r.Parameters); ok {
			if err := ev.Validate(); err != nil {
				t.Fatalf("invalid DNS event: %v", err)
			}
		}
	})
}

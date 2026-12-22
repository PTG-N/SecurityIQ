package tiset

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Entry is one line of a set: Type is a line type ("sha256", "allow-ip", ...).
type Entry struct {
	Type  string
	Value string
	Score int
}

// Encode writes a set with the header counts filled in. The server has its
// own encoder (threat-intel/device-set.ts); this one serves tests and tools.
func Encode(h Header, entries []Entry) []byte {
	h.Counts = map[string]int{}
	for _, e := range entries {
		h.Counts[e.Type]++
	}
	var b bytes.Buffer
	b.WriteString(Format + "\n")
	hj, _ := json.Marshal(h)
	b.Write(hj)
	b.WriteByte('\n')
	for _, e := range entries {
		if strings.HasPrefix(e.Type, "allow-") {
			fmt.Fprintf(&b, "%s %s\n", e.Type, e.Value)
		} else {
			fmt.Fprintf(&b, "%s %s %d\n", e.Type, e.Value, e.Score)
		}
	}
	return b.Bytes()
}

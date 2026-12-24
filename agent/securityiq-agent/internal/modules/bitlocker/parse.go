package bitlocker

import (
	"bytes"
	"encoding/json"
	"errors"
)

// parseRecovery reads read-recovery output. Every id and password is
// checked; anything else is refused without echoing the output.
func parseRecovery(out []byte) ([]Recovery, error) {
	var r struct {
		OK       bool `json:"ok"`
		Recovery []struct {
			ID       string `json:"id"`
			Password string `json:"password"`
		} `json:"recovery"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out), &r); err != nil || !r.OK {
		return nil, errors.New("read-recovery: unexpected output")
	}
	recs := make([]Recovery, 0, len(r.Recovery))
	for _, x := range r.Recovery {
		if checkProtector(x.ID) != nil || !passwordRe.MatchString(x.Password) {
			return nil, errors.New("read-recovery: malformed protector")
		}
		recs = append(recs, Recovery{ID: x.ID, Password: []byte(x.Password)})
	}
	return recs, nil
}

func clearRecovery(recs []Recovery) {
	for i := range recs {
		clear(recs[i].Password)
	}
}

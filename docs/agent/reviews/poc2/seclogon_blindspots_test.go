// PoC (security review 2, 11 Dec 2026, SR2-05 and SR2-06). NOT part of the build.
// Copy into internal/modules/telemetry/ of a TEMPORARY copy of the agent tree:
//
//	go test -run TestPoC2 -v ./internal/modules/telemetry/
package telemetry

import (
	"testing"
	"time"

	"github.com/securityiq/agent/internal/sensors/etw"
)

// SR2-05: any SUCCESSFUL logon (RDP, interactive, network) by an account
// whose name ends in "$" is dropped as a "service identity". A hidden user
// ("backdoor$") or a stolen/created machine account is never reported.
func TestPoC2DollarAccountLogonDropped(t *testing.T) {
	m := newSecLogonMapper(true)
	now := time.Now()
	for _, lt := range []int{2, 3, 10} {
		e := etw.SecEvent{EventID: etw.SecLogonSuccess, Time: now, User: "backdoor$", Domain: "CORP",
			UserSID: "S-1-5-21-1-2-3-1337", LogonID: "0x1234", LogonType: lt, IP: "10.9.9.9"}
		if _, why := m.MapWhy(e, now); why != "" {
			t.Logf("CONFIRMED: logon type %d by CORP\\backdoor$ from 10.9.9.9 dropped (%s)", lt, why)
		}
	}
}

// SR2-06: a burst of failed logons shorter than the 60 s window becomes ONE
// event without a count; the count is only emitted if the same key recurs
// after the window.
func TestPoC2BruteForceBurstCountLost(t *testing.T) {
	m := newSecLogonMapper(false)
	start := time.Now()
	emitted, counted := 0, 0
	for i := 0; i < 5000; i++ {
		at := start.Add(time.Duration(i) * 10 * time.Millisecond) // 50 s burst
		e := etw.SecEvent{EventID: etw.SecLogonFailure, Time: at, User: "administrator", Domain: "CORP",
			LogonType: 3, IP: "10.9.9.9", Status: "0xc000006d", SubStatus: "0xc000006a"}
		if ev, ok := m.Map(e, at); ok {
			emitted++
			if c, ok := ev.Raw["repeat_count"].(int); ok {
				counted += c
			}
		}
	}
	t.Logf("CONFIRMED: 5000 failed logons in 50 s -> %d event(s), repeat_count total %d", emitted, counted)
}

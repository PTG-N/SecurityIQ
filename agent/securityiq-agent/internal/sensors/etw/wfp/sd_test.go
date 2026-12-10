package wfp

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestSIDBytes(t *testing.T) {
	b, err := SIDBytes("S-1-5-18")
	if err != nil || hex.EncodeToString(b) != "010100000000000512000000" {
		t.Fatalf("S-1-5-18: %x %v", b, err)
	}
	b, err = SIDBytes("S-1-5-80-1-2-3-4-5")
	if err != nil || len(b) != 8+24 || b[1] != 6 || b[7] != 5 || b[8] != 80 {
		t.Fatalf("service SID: %x %v", b, err)
	}
	for _, bad := range []string{"", "S-1", "X-1-5-18", "S-2-5-18", "S-1-x-18", "S-1-5-99999999999", "S-1-5-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1"} {
		if _, err := SIDBytes(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestMatchSecurityDescriptor pins the self-relative bytes of
// O:SYG:SYD:(A;;CC;;;SY), the descriptor the agent permit uses. The value
// is what ConvertStringSecurityDescriptorToSecurityDescriptorW returns for
// that SDDL (header, owner, group, then the DACL).
func TestMatchSecurityDescriptor(t *testing.T) {
	sd, err := MatchSecurityDescriptor([]string{SIDLocalSystem})
	if err != nil {
		t.Fatal(err)
	}
	want := "" +
		"01000480" + "14000000" + "20000000" + "00000000" + "2c000000" + // header
		"010100000000000512000000" + // owner SY
		"010100000000000512000000" + // group SY
		"02001c000100" + "0000" + // ACL rev 2, size 28, 1 ACE
		"00001400" + "01000000" + "010100000000000512000000" // ACCESS_ALLOWED, CC, SY
	if got := hex.EncodeToString(sd); got != want {
		t.Fatalf("SD\n got %s\nwant %s", got, want)
	}
	two, err := MatchSecurityDescriptor([]string{SIDLocalSystem, SIDNetworkService})
	if err != nil || len(two) != len(sd)+20 || !bytes.Contains(two, []byte{1, 1, 0, 0, 0, 0, 0, 5, 20, 0, 0, 0}) {
		t.Fatalf("two SIDs: %x %v", two, err)
	}
	if two[0x2c+4] != 2 {
		t.Fatalf("ACE count %d", two[0x2c+4])
	}
	if _, err := MatchSecurityDescriptor(nil); err == nil {
		t.Fatal("empty SID list accepted")
	}
	if _, err := MatchSecurityDescriptor([]string{"bogus"}); err == nil {
		t.Fatal("bad SID accepted")
	}
	if s := SDDL([]string{SIDLocalSystem, SIDLocalService, SIDNetworkService}); s != "O:SYG:SYD:(A;;CC;;;SY)(A;;CC;;;LS)(A;;CC;;;NS)" {
		t.Fatalf("SDDL %s", s)
	}
}

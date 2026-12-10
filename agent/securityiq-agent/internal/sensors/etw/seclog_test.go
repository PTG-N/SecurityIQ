package etw

import (
	"os"
	"testing"
	"time"
	"unsafe"
)

func readSample(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseSecEvent(t *testing.T) {
	e, err := ParseSecEvent(readSample(t, "sec4624.xml"))
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 12, 9, 21, 14, 3, 512486100, time.UTC)
	if e.EventID != 4624 || !e.Time.Equal(want) || e.Account() != `CORP\alice` || e.LogonType != 10 ||
		e.IP != "192.0.2.44" || e.LogonID != "0x9c41b2" || !e.Elevated || e.AuthPkg != "Negotiate" ||
		e.LogonProc != "User32" || e.Process != `C:\Windows\System32\svchost.exe` || e.RecordID != 184467 ||
		e.UserSID != "S-1-5-21-1111111111-2222222222-3333333333-1104" {
		t.Fatalf("%+v", e)
	}
	f, err := ParseSecEvent(readSample(t, "sec4625.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if f.EventID != 4625 || f.Account() != `WIN-VM01\administrator` || f.IP != "198.51.100.7" || f.Port != 51234 ||
		f.Workstation != "KALI" || f.Process != "" || FailureReason(f.Status, f.SubStatus) != "bad_password" {
		t.Fatalf("%+v", f)
	}
	o, err := ParseSecEvent(readSample(t, "sec4634.xml"))
	if err != nil || o.EventID != 4634 || o.LogonID != "0x9c41b2" || o.IP != "" {
		t.Fatalf("%+v %v", o, err)
	}
	if _, err := ParseSecEvent(`<Event><System><EventID>4688</EventID></System></Event>`); err == nil {
		t.Fatal("non-logon event accepted")
	}
	if _, err := ParseSecEvent(`<Event><System>`); err == nil {
		t.Fatal("truncated XML accepted")
	}
}

func TestLogonNames(t *testing.T) {
	if LogonTypeName(3) != "network" || LogonTypeName(10) != "remote_interactive" || LogonTypeName(99) != "other" {
		t.Fatal("logon type names")
	}
	if FailureReason("0xc000006d", "0xc0000064") != "unknown_user" || FailureReason("0xC0000234", "0x0") != "account_locked" {
		t.Fatal("failure reasons")
	}
}

func TestAuditPolicyInformationLayout(t *testing.T) {
	var a AuditPolicyInformation
	if unsafe.Sizeof(a) != 36 || unsafe.Offsetof(a.AuditingInformation) != 16 || unsafe.Alignof(a) != 4 {
		t.Fatalf("size %d off %d align %d", unsafe.Sizeof(a), unsafe.Offsetof(a.AuditingInformation), unsafe.Alignof(a))
	}
}

// TestParseSecEventVM parses records in the exact layout the Windows VM
// rendered on 10 Dec 2026: "-" for absent address and port, the NULL SID
// for an unknown account, padded LogonProcessName.
func TestParseSecEventVM(t *testing.T) {
	f, err := ParseSecEvent(readSample(t, "sec4625-vm-nouser.xml"))
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 12, 10, 10, 56, 22, 681532700, time.UTC)
	if f.EventID != SecLogonFailure || !f.Time.Equal(want) || f.RecordID != 291734 || f.Computer != "PMF-SYS194-6000" ||
		f.Account() != `PMF-SYS194-6000\siq-test-nouser-162621` || f.UserSID != "S-1-0-0" || f.LogonType != 3 ||
		f.IP != "" || f.Port != 0 || f.Workstation != "PMF-SYS194-6000" || f.LogonProc != "Advapi" || f.AuthPkg != "Negotiate" ||
		f.Status != "0xc000006d" || f.SubStatus != "0xc0000064" || f.SubjectUser != "vm.owner" ||
		FailureReason(f.Status, f.SubStatus) != "unknown_user" {
		t.Fatalf("%+v", f)
	}
	o, err := ParseSecEvent(readSample(t, "sec4624-vm-network.xml"))
	if err != nil || o.EventID != SecLogonSuccess || o.LogonID != "0x4a1f2c0" || o.Elevated || o.IP != "" {
		t.Fatalf("%+v %v", o, err)
	}
	x, err := ParseSecEvent(readSample(t, "sec4634-vm-network.xml"))
	if err != nil || x.EventID != SecLogoff || x.LogonID != "0x4a1f2c0" || x.LogonType != 3 {
		t.Fatalf("%+v %v", x, err)
	}
}

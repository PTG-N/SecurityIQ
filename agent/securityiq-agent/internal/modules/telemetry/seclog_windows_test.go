//go:build windows

package telemetry

import (
	"context"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/securityiq/agent/internal/events"
	"github.com/securityiq/agent/internal/sensors/etw"
)

// TestSecurityLogLive subscribes to the Security log, causes one failed
// network logon of a non-existent local account (LogonUserW with a wrong
// password: no account is created, locked or changed), and checks that
// the 4625 arrives and maps to a logon event with outcome=failure.
// Elevated, opt-in: SECURITYIQ_ETW_LIVE=1. Reports the audit policy and
// skips when failure auditing is off.
func TestSecurityLogLive(t *testing.T) {
	if os.Getenv("SECURITYIQ_ETW_LIVE") != "1" {
		t.Skip("set SECURITYIQ_ETW_LIVE=1 in an elevated PowerShell")
	}
	audit, aerr := etw.QueryLogonAudit()
	t.Logf("audit policy: %+v (err %v)", audit, aerr)
	sub, err := etw.SubscribeSecurityLogons()
	if err != nil {
		t.Skipf("Security log not readable (run elevated): %v", err)
	}
	defer sub.Close()
	if aerr == nil && !audit.LogonFailure {
		t.Skip(`"Audit Logon" failure auditing is off; enable it with: auditpol /set /subcategory:"Logon" /failure:enable`)
	}
	user := "siq-test-nouser-" + time.Now().Format("150405")
	got := make(chan events.Event, 16)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	m := newSecLogonMapper(true)
	done := make(chan error, 1)
	go func() {
		done <- sub.Run(ctx, func(x string) {
			se, err := etw.ParseSecEvent(x)
			if err != nil {
				t.Logf("parse: %v", err)
				return
			}
			if e, ok := m.Map(se, time.Now()); ok {
				got <- e
			}
		})
	}()
	time.Sleep(time.Second)
	failLogon(t, user)
	for {
		select {
		case e := <-got:
			if strings.HasSuffix(strings.ToLower(e.User), strings.ToLower(user)) {
				validate(t, e)
				if e.Type != events.Logon || e.Raw["outcome"] != "failure" {
					t.Fatalf("%+v", e)
				}
				t.Logf("4625 seen: user=%s reason=%v type=%v", e.User, e.Raw["failure_reason"], e.Raw["logon_type"])
				cancel()
				<-done
				return
			}
			t.Logf("other logon event: %s %s %v", e.Type, e.User, e.Raw["logon_type"])
		case <-ctx.Done():
			t.Fatal("no 4625 for the test account within 20 s")
		}
	}
}

func failLogon(t *testing.T, user string) {
	t.Helper()
	p := syscall.NewLazyDLL("advapi32.dll").NewProc("LogonUserW")
	u, _ := syscall.UTF16PtrFromString(user)
	d, _ := syscall.UTF16PtrFromString(".")
	pw, _ := syscall.UTF16PtrFromString("wrong-password-for-test")
	var h syscall.Handle
	r, _, _ := p.Call(uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(pw)),
		3 /* LOGON32_LOGON_NETWORK */, 0, uintptr(unsafe.Pointer(&h)))
	if r != 0 {
		syscall.CloseHandle(h)
		t.Fatal("logon of a non-existent account succeeded")
	}
}

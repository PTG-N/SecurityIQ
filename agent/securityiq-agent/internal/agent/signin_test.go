package agent

import (
	"context"
	"errors"
	"io"
	"log"
	"testing"

	"github.com/securityiq/agent/internal/module"
)

func TestUserSignInFailsClosedBeforeEnrolmentAndWorksAfter(t *testing.T) {
	cp := newFakeCP(t)
	a, err := New(Config{ServerURL: cp.srv.URL, StateDir: t.TempDir(), EnrolmentToken: "single-use-token", RootCAs: cp.rootCAs(),
		Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	rt, ok := a.host.ForModule(probeModule("access")).(module.UserSignIn)
	if !ok {
		t.Fatal("module runtime lacks module.UserSignIn")
	}
	start := module.UserSignInStart{CodeChallenge: "c", State: "s", RedirectURI: "http://127.0.0.1:3128/signin/callback"}
	if _, err := rt.StartUserSignIn(context.Background(), start); !errors.Is(err, module.ErrNoUserSignIn) {
		t.Fatalf("before enrolment: %v", err)
	}
	if err := a.Enrol(context.Background()); err != nil {
		t.Fatal(err)
	}
	bad := start
	bad.RedirectURI = "http://evil.example:80/cb"
	if _, err := rt.StartUserSignIn(context.Background(), bad); err == nil {
		t.Fatal("non-loopback redirect accepted")
	}
	st, err := rt.StartUserSignIn(context.Background(), start)
	if err != nil || st.RequestID != "req-1" {
		t.Fatalf("start: %+v %v", st, err)
	}
	if _, err := rt.RedeemUserSignIn(context.Background(), module.UserSignInRedeem{RequestID: "req-1", Code: "wrong", CodeVerifier: "v"}); err == nil {
		t.Fatal("wrong code redeemed")
	}
	tk, err := rt.RedeemUserSignIn(context.Background(), module.UserSignInRedeem{RequestID: "req-1", Code: "code-1", CodeVerifier: "v"})
	if err != nil || tk.Ticket != "ticket-secret" || !tk.MFA {
		t.Fatalf("redeem: %+v %v", tk, err)
	}
}

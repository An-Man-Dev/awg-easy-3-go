package service

import (
	"errors"
	"testing"
	"time"

	"awg-panel/internal/model"
	"awg-panel/internal/store"
)

func TestSecurityRecoveryIsOnlyForLogin(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err = st.Initialize("security-fixture-password", false, model.Addresses{Revision: 1, VPNHost: "vpn.example.com"}); err != nil {
		t.Fatal(err)
	}
	svc := &Service{store: st}
	security, err := svc.Security()
	if err != nil {
		t.Fatal(err)
	}
	account, err := security.Login("admin", "security-fixture-password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = security.Login("missing", "security-fixture-password"); !errors.Is(err, ErrInvalidLogin) {
		t.Fatal("unknown account admitted", err)
	}
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	codes, err := security.EnableMFA(account.ID, account.Revision, secret, "287082", time.Unix(59, 0))
	if err != nil {
		t.Fatal(err)
	}
	account, err = security.Current(account.ID)
	if err != nil || !account.TOTPEnabled {
		t.Fatal("missing enabled factor", err)
	}
	proof := Proof{Code: codes[0]}
	now := time.Unix(60, 0)
	checks := []struct {
		name string
		run  func() error
	}{
		{"confirmation", func() error { return security.Confirm(account.ID, proof, now) }},
		{"password", func() error {
			return security.ChangePassword(account.ID, "replacement-password", "replacement-password", proof)
		}},
		{"disable", func() error { _, err := security.ManageMFA(account.ID, proof, true, now); return err }},
		{"reset", func() error { return security.ResetMFA(account.ID, account.ID, proof, now) }},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			var failure *Failure
			if err := check.run(); !errors.As(err, &failure) || failure.Kind != InvalidInput {
				t.Fatal("recovery code accepted for mutation", err)
			}
		})
	}
	status, err := security.Status(account.ID)
	if err != nil || status.RecoveryRemaining != len(codes) {
		t.Fatal("rejected proof consumed a recovery code", err)
	}
	if err = security.VerifyLoginCode(account.ID, account.Revision, codes[0], now); err != nil {
		t.Fatal("recovery login failed", err)
	}
	if err = security.VerifyLoginCode(account.ID, account.Revision, codes[0], now); !errors.Is(err, store.ErrMFAInvalid) {
		t.Fatal("recovery code reused", err)
	}

	// Two concurrent confirmations must not both authorize work with one code.
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- security.Confirm(account.ID, Proof{Code: "359152"}, now) }()
	}
	successes, replays := 0, 0
	for range 2 {
		err := <-results
		switch {
		case err == nil:
			successes++
		case errors.Is(err, store.ErrMFAInvalid):
			replays++
		default:
			t.Fatal(err)
		}
	}
	if successes != 1 || replays != 1 {
		t.Fatalf("successes=%d replays=%d", successes, replays)
	}
	// A failed proof must leave the factor enabled; the next valid code disables it.
	if _, err = security.ManageMFA(account.ID, Proof{Code: "359152"}, true, now); !errors.Is(err, store.ErrMFAInvalid) {
		t.Fatal("mutation accepted a spent code", err)
	}
	status, err = security.Status(account.ID)
	if err != nil || !status.Enabled {
		t.Fatal("failed proof changed MFA", err)
	}
	if _, err = security.ManageMFA(account.ID, Proof{Code: "969429"}, true, time.Unix(90, 0)); err != nil {
		t.Fatal(err)
	}
	status, err = security.Status(account.ID)
	if err != nil || status.Enabled {
		t.Fatal("MFA still enabled", err)
	}
}

func TestPreparedCredentialsRejectConcurrentReset(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const initial = "security-fixture-password"
	if err = st.Initialize(initial, false, model.Addresses{Revision: 1, VPNHost: "vpn.example.com"}); err != nil {
		t.Fatal(err)
	}
	security, err := (&Service{store: st}).Security()
	if err != nil {
		t.Fatal(err)
	}
	finish := security.PrepareLogin("admin", initial)
	commit, err := security.PreparePasswordChange(model.BootstrapAccountID, "another-password", "another-password", Proof{Password: initial})
	if err != nil {
		t.Fatal(err)
	}
	if err = st.RecoverAdminPassword("reset-password"); err != nil {
		t.Fatal(err)
	}
	if _, err = finish(); !errors.Is(err, ErrInvalidLogin) {
		t.Fatal("stale login", err)
	}
	if err = commit(); !errors.Is(err, store.ErrCredentialsChanged) {
		t.Fatal("stale update", err)
	}
}

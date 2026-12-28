package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"awg-panel/internal/model"
	"awg-panel/internal/service"
	"awg-panel/internal/store"
)

func TestPasswordChangeRevokesAllSessions(t *testing.T) {
	a := testAPI(t)
	origin := "http://10.8.0.1:8881"
	login := func(password string) (*http.Cookie, string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"password": password})
		w := request(a, "POST", "/api/login", string(body), nil, "", origin)
		if w.Code != 200 {
			t.Fatalf("login: %d", w.Code)
		}
		var data struct {
			CSRF string `json:"csrf"`
		}
		json.Unmarshal(w.Body.Bytes(), &data)
		return w.Result().Cookies()[0], data.CSRF
	}
	first, csrf := login("test-password-12345")
	second, _ := login("test-password-12345")
	const good = `{"currentPassword":"test-password-12345","newPassword":"replacement-password-123","confirmPassword":"replacement-password-123"}`
	for _, tc := range []struct {
		cookie       *http.Cookie
		csrf, origin string
		want         int
	}{{nil, "", origin, 401}, {first, "", origin, 403}, {first, csrf, "https://evil.example", 403}} {
		if w := request(a, "PUT", "/api/account/password", good, tc.cookie, tc.csrf, tc.origin); w.Code != tc.want {
			t.Fatalf("authorization: got %d want %d", w.Code, tc.want)
		}
	}
	bad := `{"currentPassword":"incorrect-password","newPassword":"replacement-password-123","confirmPassword":"replacement-password-123"}`
	if w := request(a, "PUT", "/api/account/password", bad, first, csrf, origin); w.Code != 400 {
		t.Fatal("incorrect current password accepted")
	}
	if w := request(a, "GET", "/api/session", "", first, "", origin); w.Code != 200 {
		t.Fatal("failed change revoked session")
	}
	a.externalLoginGate <- struct{}{}
	a.vpnLoginGate <- struct{}{}
	if w := request(a, "PUT", "/api/account/password", good, first, csrf, origin); w.Code != 200 {
		t.Fatalf("change: %d", w.Code)
	}
	<-a.externalLoginGate
	<-a.vpnLoginGate
	for _, cookie := range []*http.Cookie{first, second} {
		if w := request(a, "GET", "/api/session", "", cookie, "", origin); w.Code != 401 {
			t.Fatal("old session survived")
		}
	}
	a.access.mu.Lock()
	a.access.publicLogin, a.access.vpnLogin, a.access.authenticated = attemptPool{}, attemptPool{}, attemptPool{}
	a.access.mu.Unlock()
	if w := request(a, "POST", "/api/login", `{"password":"test-password-12345"}`, nil, "", origin); w.Code != 401 {
		t.Fatal("old password accepted")
	}
	login("replacement-password-123")
	// Concurrent sign-in work on the same gate is bounded.
	a.vpnLoginGate <- struct{}{}
	if w := request(a, "POST", "/api/login", `{"password":"replacement-password-123"}`, nil, "", origin); w.Code != 429 {
		t.Fatal("login ignored authentication gate")
	}
	<-a.vpnLoginGate
}

func TestPasswordChangeRechecksTOTPAtCommit(t *testing.T) {
	a := testAPI(t)
	root := accountSession(a, model.BootstrapAccountID)
	secret, _ := enableHTTP(t, a, root)
	const password = "replacement-password-123"
	prepare := func(code string) (func() error, error) {
		return a.security.PreparePasswordChange(model.BootstrapAccountID, password, password, service.Proof{Code: code})
	}
	code := totpNow(secret)
	commit, err := prepare(code)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.security.Confirm(model.BootstrapAccountID, service.Proof{Code: code}, time.Now()); err != nil {
		t.Fatal("preparation spent the code", err)
	}
	if err = commit(); !errors.Is(err, store.ErrMFAInvalid) {
		t.Fatal("commit accepted a spent code", err)
	}
	if retry, err := prepare(code); retry != nil || !errors.Is(err, store.ErrMFAInvalid) {
		t.Fatal("spent code reached the commit stage", err)
	}
}

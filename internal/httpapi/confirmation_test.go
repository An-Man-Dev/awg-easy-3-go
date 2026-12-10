package httpapi

import (
	"awg-panel/internal/model"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func proofRequest(a *apiFixture, method, path, body string, cookie *http.Cookie, password, code string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "10.8.0.2:12345"
	r.Header.Set("Origin", "http://10.8.0.1:8881")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", "test-csrf")
	r.Header.Set("X-Action-Password", password)
	r.Header.Set("X-Action-TOTP", code)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}
func TestSensitiveActionProofAndTOTPReplay(t *testing.T) {
	a := testAPI(t)
	root := accountSession(a, model.BootstrapAccountID)
	path := "/api/peers/" + a.service.List()[0].ID + "/export"
	for _, tc := range []struct {
		password string
		status   int
	}{{"", 428}, {"wrong", 400}, {"test-password-12345", 200}} {
		w := proofRequest(a, "POST", path, `{}`, root, tc.password, "")
		if w.Code != tc.status {
			t.Fatal("password confirmation", w.Code)
		}
	}
	secret, _ := enableHTTP(t, a, root)
	if w := proofRequest(a, "POST", path, `{}`, root, "test-password-12345", ""); w.Code != 428 {
		t.Fatal("password bypassed enabled TOTP", w.Code)
	}
	code := totpNow(secret)
	if w := proofRequest(a, "POST", path, `{}`, root, "", code); w.Code != 200 {
		t.Fatal("TOTP without password", w.Code)
	}
	if w := proofRequest(a, "DELETE", "/api/account/sessions", "", root, "", code); w.Code != 400 {
		t.Fatal("TOTP reused for another operation", w.Code)
	}
}
func TestSensitiveRoutesRequireProof(t *testing.T) {
	a := testAPI(t)
	root := accountSession(a, model.BootstrapAccountID)
	for _, tc := range []struct{ method, path string }{
		{"DELETE", "/api/keys/stored"}, {"PUT", "/api/key-policy"}, {"PUT", "/api/addresses"}, {"POST", "/api/network-reapply"},
		{"POST", "/api/accounts"}, {"PUT", "/api/accounts/some-id"}, {"DELETE", "/api/accounts/some-id"}, {"DELETE", "/api/account/sessions"},
		{"POST", "/api/peers/some-id/reissue"}, {"DELETE", "/api/peers/some-id"}, {"PATCH", "/api/peers/some-id"},
		{"GET", "/api/peers/some-id/config"}, {"GET", "/api/peers/some-id/qr"}, {"GET", "/api/peers/some-id/link"},
	} {
		if w := proofRequest(a, tc.method, tc.path, `{}`, root, "", ""); w.Code != 428 {
			t.Fatal(tc, w.Code)
		}
	}
}

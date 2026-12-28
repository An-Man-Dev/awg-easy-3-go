package httpapi

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"awg-panel/internal/model"
)

func TestLoginAndExportAuditExcludeSecrets(t *testing.T) {
	a := testAPI(t)
	origin := "http://10.8.0.1:8881"
	const wrongPassword = "submitted-wrong-secret"
	w := request(a, "POST", "/api/login", `{"password":"`+wrongPassword+`"}`, nil, "", origin)
	if w.Code != 401 {
		t.Fatal("wrong password accepted", w.Code)
	}
	w = request(a, "POST", "/api/login", `{"password":"test-password-12345"}`, nil, "", origin)
	if w.Code != 200 {
		t.Fatal("login failed", w.Code)
	}
	cookies := w.Result().Cookies()
	account, err := a.security.Current(model.BootstrapAccountID)
	if err != nil {
		t.Fatal(err)
	}
	// The verifier must also record a rejected second-factor check, without its input.
	const invalidCode = "invalid-secret-code"
	if err = a.security.VerifyLoginCode(account.ID, account.Revision, invalidCode, time.Now()); err == nil {
		t.Fatal("invalid second factor accepted")
	}
	state := a.state(t)
	if _, err = a.service.ExportFor(account.ID, state.Peers[0].ID); err != nil {
		t.Fatal(err)
	}
	const archivePassword = "archive-secret-password"
	archive, err := a.service.ExportArchive(account.ID, true, "password", archivePassword)
	if err != nil {
		t.Fatal(err)
	}
	clear(archive)
	events, err := a.store.Audit()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, event := range events {
		seen[event.Action] = true
		if event.Actor != account.ID || event.At == "" {
			t.Fatal("missing actor or timestamp")
		}
	}
	for _, action := range []string{"login.password.failed", "login.succeeded", "login.mfa.failed", "device.export.prepared", "configuration.export.prepared"} {
		if !seen[action] {
			t.Fatalf("missing %s event", action)
		}
	}
	raw, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{wrongPassword, "test-password-12345", invalidCode, archivePassword, state.PrivateKey, state.Peers[0].PrivateKey, cookies[0].Value} {
		if secret != "" && strings.Contains(string(raw), secret) {
			t.Fatal("secret appeared in audit")
		}
	}
}

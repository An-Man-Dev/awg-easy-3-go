package httpapi

import (
	"awg-panel/internal/model"
	"awg-panel/internal/portable"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type testTransfer struct {
	Password string `json:"currentPassword"`
	Code     string `json:"code"`
	Secret   string `json:"secret"`
	Mode     string `json:"mode"`
	Include  bool   `json:"includeClientKeys"`

	Ticket    string              `json:"ticket"`
	Confirm   bool                `json:"confirm"`
	Selection *portable.Selection `json:"selection,omitempty"`
	Archive   []byte              `json:"-"`
}

func transferCall(a *apiFixture, path string, body testTransfer, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
	a.access.mu.Lock()
	a.access.publicLogin, a.access.vpnLogin, a.access.authenticated = attemptPool{}, attemptPool{}, attemptPool{}
	a.access.mu.Unlock()
	b, _ := json.Marshal(body)
	contentType := "application/json"
	if path != "export" {
		contentType = transferMediaType
		b = append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
		b = append(b, body.Archive...)
	}
	r := httptest.NewRequest("POST", "https://panel.example.com/api/transfer/"+path, bytes.NewReader(b))
	r.RemoteAddr = "198.51.100.12:12345"
	r.Header.Set("Origin", "https://panel.example.com")
	r.Header.Set("Content-Type", contentType)
	r.Header.Set("X-CSRF-Token", csrf)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}
func TestTransferAuthorizationAndPreviewBinding(t *testing.T) {
	a := testAPI(t, true)
	cookie := accountSession(a, model.BootstrapAccountID)
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	req := testTransfer{Password: "test-password-12345", Secret: key, Mode: "key", Include: false}
	for _, tc := range []struct {
		cookie *http.Cookie
		csrf   string
		status int
	}{{nil, "test-csrf", 401}, {cookie, "wrong", 403}} {
		if w := transferCall(a, "export", req, tc.cookie, tc.csrf); w.Code != tc.status {
			t.Fatal("auth gate", w.Code)
		}
	}
	req.Password = "wrong"
	if w := transferCall(a, "export", req, cookie, "test-csrf"); w.Code != 400 {
		t.Fatal("password not checked", w.Code)
	}
	req.Password = "test-password-12345"
	w := transferCall(a, "export", req, cookie, "test-csrf")
	if w.Code != 200 {
		t.Fatal("export", w.Code, w.Body.String())
	}
	encrypted := bytes.Clone(w.Body.Bytes())
	snap, err := portable.Decrypt(encrypted, key)
	if err != nil || snap.State.Peers[0].PrivateKey != "" {
		t.Fatal("exclusion", err)
	}
	req.Archive = encrypted
	preview := func() string {
		t.Helper()
		w := transferCall(a, "preview", req, cookie, "test-csrf")
		if w.Code != 200 {
			t.Fatal("preview", w.Code, w.Body.String())
		}
		var p struct {
			Ticket           string
			Current          portable.Summary
			CurrentInventory struct {
				Accounts []map[string]string
				Devices  []map[string]string
			}
			IncomingInventory struct {
				Accounts []map[string]string
				Devices  []map[string]string
			}
		}
		json.Unmarshal(w.Body.Bytes(), &p)
		if p.Current.Accounts == 0 || len(p.CurrentInventory.Accounts) == 0 || len(p.IncomingInventory.Devices) == 0 {
			t.Fatal("replacement inventory missing")
		}
		if bytes.Contains(w.Body.Bytes(), []byte(snap.State.PrivateKey)) {
			t.Fatal("secret in preview")
		}
		return p.Ticket
	}
	ticket := preview()
	other := accountSession(a, model.BootstrapAccountID)
	commit := testTransfer{Archive: encrypted, Secret: key, Confirm: true, Ticket: ticket}
	if w := transferCall(a, "import", commit, other, "test-csrf"); w.Code != 409 {
		t.Fatal("ticket shared between sessions", w.Code)
	}
	commit.Archive = append(bytes.Clone(encrypted), 0)
	if w := transferCall(a, "import", commit, cookie, "test-csrf"); w.Code != 409 {
		t.Fatal("archive mismatch", w.Code)
	}
	commit.Archive = encrypted
	commit.Ticket = preview()
	a.access.mu.Lock()
	p := a.access.transfers[cookie.Value]
	p.Expires = time.Now().Add(-time.Second)
	a.access.transfers[cookie.Value] = p
	a.access.mu.Unlock()
	if w := transferCall(a, "import", commit, cookie, "test-csrf"); w.Code != 409 {
		t.Fatal("expired ticket", w.Code)
	}
	if !a.store.ImportAvailable() {
		t.Fatal("rejected requests changed destination")
	}
	// Verification is required even for an already authenticated session.
	secret, codes := enableHTTP(t, a, cookie)
	req.Code = ""
	if w := transferCall(a, "export", req, cookie, "test-csrf"); w.Code != 400 {
		t.Fatal("TOTP bypass", w.Code)
	}
	req.Code = codes[0]
	if w := transferCall(a, "export", req, cookie, "test-csrf"); w.Code != 400 {
		t.Fatal("recovery code substituted for TOTP")
	}
	req.Code = totpNow(secret)
	req.Password = ""
	if w := transferCall(a, "export", req, cookie, "test-csrf"); w.Code != 200 {
		t.Fatal("TOTP-only proof", w.Code)
	}
	if w := transferCall(a, "export", req, cookie, "test-csrf"); w.Code != 400 {
		t.Fatal("TOTP replay", w.Code)
	}
}

func TestTransferBusyBeforeBodyRead(t *testing.T) {
	a := testAPI(t, true)
	a.transferGate <- struct{}{}
	defer func() { <-a.transferGate }()
	r := httptest.NewRequest("POST", "https://panel.example.com/api/transfer/preview", nil)
	r.Body = unreadableTransferBody{t}
	w0 := httptest.NewRecorder()
	a.ServeHTTP(w0, r)
	if w0.Code != 403 {
		t.Fatal("origin must precede gate", w0.Code)
	}
	r.Header.Set("Origin", "https://panel.example.com")
	r.Header.Set("X-CSRF-Token", "test-csrf")
	r.AddCookie(accountSession(a, model.BootstrapAccountID))
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatal("missing bounded transfer admission", w.Code)
	}
}

type unreadableTransferBody struct{ t *testing.T }

func (b unreadableTransferBody) Read([]byte) (int, error) {
	b.t.Fatal("busy transfer read body")
	return 0, nil
}
func (b unreadableTransferBody) Close() error { return nil }

func TestSelectiveImportBindsInspectionAndChoices(t *testing.T) {
	a := testAPI(t, true)
	cookie := accountSession(a, model.BootstrapAccountID)
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	export := transferCall(a, "export", testTransfer{Password: "test-password-12345", Secret: key, Mode: "key", Include: true}, cookie, "test-csrf")
	if export.Code != 200 {
		t.Fatal(export.Code)
	}
	req := testTransfer{Password: "test-password-12345", Secret: key, Archive: bytes.Clone(export.Body.Bytes())}
	inspect := transferCall(a, "inspect", req, cookie, "test-csrf")
	if inspect.Code != 200 {
		t.Fatal(inspect.Code, inspect.Body.String())
	}
	var proof struct{ Ticket string }
	json.Unmarshal(inspect.Body.Bytes(), &proof)
	commit := testTransfer{Secret: key, Archive: req.Archive, Confirm: true, Ticket: proof.Ticket}
	if w := transferCall(a, "import", commit, cookie, "test-csrf"); w.Code != 409 {
		t.Fatal("inspection used as commit", w.Code)
	}
	inspect = transferCall(a, "inspect", req, cookie, "test-csrf")
	json.Unmarshal(inspect.Body.Bytes(), &proof)
	selection := &portable.Selection{Settings: []string{"serverName"}, AcceptDisruption: true}
	req.Password = ""
	req.Ticket = proof.Ticket
	req.Selection = selection
	preview := transferCall(a, "preview", req, cookie, "test-csrf")
	if preview.Code != 200 {
		t.Fatal("inspection proof", preview.Code, preview.Body.String())
	}
	json.Unmarshal(preview.Body.Bytes(), &proof)
	commit.Ticket = proof.Ticket
	commit.Selection = &portable.Selection{Settings: []string{"dns"}, AcceptDisruption: true}
	if w := transferCall(a, "import", commit, cookie, "test-csrf"); w.Code != 409 {
		t.Fatal("modified selection accepted", w.Code)
	}
}

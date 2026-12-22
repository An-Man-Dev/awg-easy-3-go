package httpapi

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"awg-panel/internal/model"
)

type stalledWriter struct {
	*httptest.ResponseRecorder
	entered chan struct{}
	release chan struct{}
}

func (w *stalledWriter) Write(p []byte) (int, error) {
	close(w.entered)
	<-w.release
	return w.ResponseRecorder.Write(p)
}

func TestSlowResponseDoesNotHoldAdmissionLock(t *testing.T) {
	a := testAPI(t)
	for _, path := range []string{"/", "/api/session", "/api/transfer"} {
		t.Run(path, func(t *testing.T) {
			w := &stalledWriter{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
			done := make(chan struct{})
			go func() { defer close(done); a.ServeHTTP(w, httptest.NewRequest("GET", path, nil)) }()
			defer func() { close(w.release); <-done }()
			select {
			case <-w.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("response did not start")
			}
			assertAdmissionAvailable(t, a.API)
		})
	}
}

func assertAdmissionAvailable(t *testing.T, a *API) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		// An exclusive waiter must complete, followed by another ordinary request.
		for _, path := range []string{"/api/transfer", "/api/session"} {
			a.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", path, nil))
		}
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Error("slow transport blocked unrelated API requests")
	}
}

type notifiedReader struct {
	io.Reader
	entered chan struct{}
}

func (r *notifiedReader) Read(p []byte) (int, error) {
	select {
	case <-r.entered:
	default:
		close(r.entered)
	}
	return r.Reader.Read(p)
}
func TestSlowRequestDoesNotHoldAdmissionLock(t *testing.T) {
	a := testAPI(t)
	reader, writer := io.Pipe()
	entered, done := make(chan struct{}), make(chan struct{})
	request := httptest.NewRequest("PUT", "/api/account/password", &notifiedReader{reader, entered})
	go func() { defer close(done); a.ServeHTTP(httptest.NewRecorder(), request) }()
	defer func() { writer.Close(); reader.Close(); <-done }()
	<-entered
	assertAdmissionAvailable(t, a.API)
}

func TestSessionAccountLimitAndFullPoolReplacement(t *testing.T) {
	a := testAPI(t)
	issue := func(cookie string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/login", nil)
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "awg_session", Value: cookie})
		}
		w := httptest.NewRecorder()
		a.newSession(w, r, model.BootstrapAccountID)
		return w
	}
	for range 20 {
		if w := issue(""); w.Code != 200 {
			t.Fatal(w.Code)
		}
	}
	if len(a.access.sessions) != 8 {
		t.Fatal("account exceeded session limit", len(a.access.sessions))
	}
	old := ""
	for token := range a.access.sessions {
		old = token
		break
	}
	a.access.enrollments[old] = enrollment{AccountID: model.BootstrapAccountID}
	for i := len(a.access.sessions); i < 128; i++ {
		a.access.sessions[model.Random(32)] = session{AccountID: "other", Expires: time.Now().Add(time.Hour)}
	}
	if w := issue(old); w.Code != 200 {
		t.Fatal("full pool prevented own replacement", w.Code)
	}
	if _, ok := a.access.sessions[old]; ok {
		t.Fatal("old session retained")
	}
	if _, ok := a.access.enrollments[old]; ok {
		t.Fatal("old enrollment retained")
	}
	if w := issue(""); w.Code != 200 {
		t.Fatal("account could not rotate its oldest session", w.Code)
	}
	if len(a.access.sessions) != 128 {
		t.Fatal("global capacity changed")
	}
}

func TestSwitchAccountAndEncodedProof(t *testing.T) {
	a := testAPI(t)
	root := accountSession(a, model.BootstrapAccountID)
	other := accountFixture(t, a, "other", "admin", "")
	r := httptest.NewRequest("POST", "/api/login", nil)
	r.AddCookie(root)
	w := httptest.NewRecorder()
	a.newSession(w, r, other.ID)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	if _, ok := a.current(r); ok {
		t.Fatal("previous session still active")
	}
	const password = "  Пароль с пробелами  "
	if err := a.store.RecoverAdminPassword(password); err != nil {
		t.Fatal(err)
	}
	r.Header.Set("X-Action-Password-Base64", base64.StdEncoding.EncodeToString([]byte(password)))
	if !a.confirmAction(httptest.NewRecorder(), r, session{AccountID: model.BootstrapAccountID}) {
		t.Fatal("encoded proof rejected")
	}
}

func TestEmbeddedWASMHeadAndRange(t *testing.T) {
	a := testAPI(t)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest("HEAD", "/profile.wasm", nil))
	if w.Code == 404 {
		t.Skip("WASM bundle not built")
	}
	if w.Code != 200 || w.Body.Len() != 0 || w.Header().Get("Content-Length") == "" {
		t.Fatal("unexpected HEAD", w.Code)
	}
	r := httptest.NewRequest("GET", "/profile.wasm", nil)
	r.Header.Set("Range", "bytes=0-3")
	w = httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 206 || w.Body.String() != "\x00asm" {
		t.Fatal("range request", w.Code)
	}
}

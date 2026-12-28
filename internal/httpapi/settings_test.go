package httpapi

import (
	"encoding/json"
	"testing"

	"awg-panel/internal/model"
)

func TestSettingsConfirmation(t *testing.T) {
	a := testAPI(t)
	root := accountSession(a, model.BootstrapAccountID)
	next, err := a.service.SettingsFor(model.BootstrapAccountID)
	if err != nil {
		t.Fatal(err)
	}
	save := func(password, code string, want int, mode string) {
		t.Helper()
		body, err := json.Marshal(next)
		if err != nil {
			t.Fatal(err)
		}
		w := proofRequest(a, "PUT", "/api/settings", string(body), root, password, code)
		if w.Code != want {
			t.Fatalf("got %d, want %d", w.Code, want)
		}
		if want == 428 {
			var challenge struct{ Confirmation string }
			if err := json.Unmarshal(w.Body.Bytes(), &challenge); err != nil || challenge.Confirmation != mode {
				t.Fatalf("expected %s challenge", mode)
			}
		}
		if want == 200 {
			next.Revision++
		}
	}

	next.ServerName = "Office"
	next.Client.MTU = 1400
	next.Client.PersistentKeepalive = 0
	save("", "", 200, "")

	next.Client.DNS = []string{"9.9.9.9"}
	save("", "", 428, "password")
	save("wrong", "", 400, "")
	save("test-password-12345", "", 200, "")

	secret, _ := enableHTTP(t, a, root)
	next.Client.AllowedIPs = []string{"10.8.0.0/24"}
	save("test-password-12345", "", 428, "totp")
	code := totpNow(secret)
	next.Revision--
	save("", code, 409, "")
	next.Revision++
	save("", code, 200, "")

	next.Client.DNS = []string{"1.1.1.1"}
	save("", code, 400, "")
	save("", "", 428, "totp")
}

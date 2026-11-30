package httpapi

import (
	"awg-panel/internal/auth"
	"awg-panel/internal/store"
	"net/http"
	"strings"
	"time"
)

// Existing credential/MFA/transfer handlers verify inside their own operation.
// Everything here requires a fresh proof attached to this exact request, never
// a reusable elevated session or a confirmation token shared by operations.
func actionNeedsProof(r *http.Request) bool {
	p := r.URL.Path
	if strings.HasPrefix(p, "/api/peers/") {
		if r.Method != "GET" && r.Method != "HEAD" {
			return true
		}
		return strings.HasSuffix(p, "/config") || strings.HasSuffix(p, "/link") || strings.HasSuffix(p, "/qr")
	}
	if r.Method == "GET" || r.Method == "HEAD" {
		return false
	}
	if p == "/api/accounts" || strings.HasPrefix(p, "/api/accounts/") {
		return !strings.HasSuffix(p, "/totp")
	}
	switch p {
	case "/api/addresses", "/api/key-policy", "/api/keys/stored", "/api/network-reapply", "/api/account/sessions":
		return true
	}
	return false
}
func validActionTOTP(code string) bool {
	if len(code) != 6 {
		return false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
func (a *API) confirmAction(w http.ResponseWriter, r *http.Request, sess session) bool {
	account, err := a.service.Store.Account(sess.AccountID)
	if err != nil {
		problem(w, 500, "Account security could not be read")
		return false
	}
	password, code := r.Header.Get("X-Action-Password"), r.Header.Get("X-Action-TOTP")
	mode := "password"
	missing := password == ""
	if account.TOTPEnabled {
		mode = "totp"
		missing = code == ""
	}
	if missing {
		jsonReply(w, 428, map[string]string{"error": "Confirm this action with fresh credentials", "confirmation": mode})
		return false
	}
	if !a.allowed(a.requestIP(r).String()) {
		problem(w, 429, "Too many confirmation attempts; try again later")
		return false
	}
	if account.TOTPEnabled {
		if !validActionTOTP(code) {
			problem(w, 400, "Enter a six-digit authenticator code")
			return false
		}
		if err = a.service.Store.VerifyMFA(account.ID, account.Revision, code, time.Now()); err != nil {
			mfaProblem(w, err, false)
			return false
		}
	} else if len(password) > 256 || !auth.VerifyPassword(account.PasswordHash, password) {
		problem(w, 400, "Current password is incorrect")
		return false
	}
	return true
}

// For handlers whose store transaction consumes the TOTP itself.
func actionPassword(account store.Account, password, code string) bool {
	if account.TOTPEnabled {
		return validActionTOTP(strings.TrimSpace(code))
	}
	return len(password) <= 256 && auth.VerifyPassword(account.PasswordHash, password)
}

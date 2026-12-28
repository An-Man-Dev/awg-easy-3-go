package httpapi

import (
	"awg-panel/internal/service"
	"net/http"
)

func (a *API) changePassword(w http.ResponseWriter, r *http.Request, sess session) {
	if !a.allowAttempt(r, false) {
		w.Header().Set("Retry-After", "30")
		problem(w, 429, "Too many password attempts; try again later")
		return
	}
	var v struct {
		Code    string `json:"code"`
		Current string `json:"currentPassword"`
		New     string `json:"newPassword"`
		Confirm string `json:"confirmPassword"`
	}
	if !decode(w, r, &v) {
		return
	}

	select {
	case a.passwordGate <- struct{}{}:
		defer func() { <-a.passwordGate }()
	default:
		problem(w, 429, "Password change is busy; try again shortly")
		return
	}
	// Release the exclusive lock only during preparation. Session, origin and
	// credentials must all still be valid before the atomic commit and revocation.
	commit, err := func() (func() error, error) {
		a.configMu.Unlock()
		defer a.configMu.Lock()
		return a.security.PreparePasswordChange(sess.AccountID, v.New, v.Confirm, service.Proof{Password: v.Current, Code: v.Code})
	}()
	if !a.admit(w, r) || !a.validOrigin(w, r) {
		return
	}
	current, ok := a.authorize(w, r, policyFor(r))
	if !ok {
		return
	}
	if current.AccountID != sess.AccountID {
		problem(w, 401, "Authentication required")
		return
	}
	if err == nil {
		err = commit()
	}
	if err != nil {
		mfaProblem(w, err, false)
		return
	}
	a.access.mu.Lock()
	a.access.revokeAccountLocked(sess.AccountID, "")
	a.access.mu.Unlock()
	a.cookie(w, r, "", -1)
	jsonReply(w, 200, map[string]bool{"ok": true})
}

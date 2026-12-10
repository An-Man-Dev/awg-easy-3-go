package httpapi

import (
	"awg-panel/internal/service"
	"net/http"
)

func (a *API) changePassword(w http.ResponseWriter, r *http.Request) {
	if !a.allowed(a.requestIP(r).String()) {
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

	// Login and password changes share a gate: an old-password login cannot create
	// a fresh session after revocation. Recheck this request's session after entry.
	select {
	case a.loginGate <- struct{}{}:
		defer func() { <-a.loginGate }()
	default:
		problem(w, 429, "Authentication is busy; try again shortly")
		return
	}
	sess, ok := a.current(r)
	if !ok {
		problem(w, 401, "Authentication required")
		return
	}
	if err := a.security.ChangePassword(sess.AccountID, v.New, v.Confirm, service.Proof{Password: v.Current, Code: v.Code}); err != nil {
		mfaProblem(w, err, false)
		return
	}
	a.access.mu.Lock()
	a.access.revokeAccountLocked(sess.AccountID, "")
	a.access.mu.Unlock()
	a.cookie(w, r, "", -1)
	jsonReply(w, 200, map[string]bool{"ok": true})
}

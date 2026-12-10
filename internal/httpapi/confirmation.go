package httpapi

import (
	"awg-panel/internal/service"
	"net/http"
	"time"
)

func (a *API) confirmAction(w http.ResponseWriter, r *http.Request, sess session) bool {
	account, err := a.security.Current(sess.AccountID)
	if err != nil {
		problem(w, 500, "Account security could not be read")
		return false
	}
	proof := service.Proof{Password: r.Header.Get("X-Action-Password"), Code: r.Header.Get("X-Action-TOTP")}
	mode, missing := "password", proof.Password == ""
	if account.TOTPEnabled {
		mode, missing = "totp", proof.Code == ""
	}
	if missing {
		jsonReply(w, 428, map[string]string{"error": "Confirm this action with fresh credentials", "confirmation": mode})
		return false
	}
	if !a.allowed(a.requestIP(r).String()) {
		problem(w, 429, "Too many confirmation attempts; try again later")
		return false
	}
	if err = a.security.Confirm(sess.AccountID, proof, time.Now()); err != nil {
		mfaProblem(w, err, false)
		return false
	}
	return true
}

package httpapi

import (
	"awg-panel/internal/service"
	"net/http"
	"strings"
)

func (a *API) accounts(w http.ResponseWriter, r *http.Request, sess session) {
	if strings.HasSuffix(r.URL.Path, "/totp") && r.Method == "DELETE" {
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/accounts/"), "/totp")
		if id == "" || strings.Contains(id, "/") {
			problem(w, 404, "Account not found")
			return
		}
		a.adminResetMFA(w, r, sess, id)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/sessions") && r.Method == "DELETE" {
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/accounts/"), "/sessions")
		if id == "" || strings.Contains(id, "/") {
			problem(w, 404, "Account not found")
			return
		}
		a.revokeSessions(w, r, sess, id)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/accounts")
	if id != "" {
		if !strings.HasPrefix(id, "/") || strings.Count(id, "/") != 1 {
			problem(w, 404, "Account not found")
			return
		}
		id = strings.TrimPrefix(id, "/")
		if id == "" {
			problem(w, 404, "Account not found")
			return
		}
	}
	if r.Method == "GET" && id == "" {
		list, err := a.service.AccountsFor(sess.AccountID)
		if err != nil {
			problem(w, 500, "Accounts could not be read")
			return
		}
		jsonReply(w, 200, list)
		return
	}
	if sess.Role == "user" {
		problem(w, 403, "Administrator access required")
		return
	}
	if !((id == "" && r.Method == "POST") || (id != "" && (r.Method == "PUT" || r.Method == "DELETE"))) {
		problem(w, 405, "Method not allowed")
		return
	}
	var v struct {
		service.AccountChange
		Confirm bool `json:"confirm"`
	}
	if !decode(w, r, &v) {
		return
	}
	remove := r.Method == "DELETE"
	if remove && !v.Confirm {
		problem(w, 400, "Confirm account deletion")
		return
	}
	result, err := a.service.ChangeAccount(r.Context(), sess.AccountID, id, v.AccountChange, remove)
	// Revoke while configMu still excludes login and other authenticated requests.
	// A failed post-write read requires revoking all access, not returning early.
	a.access.mu.Lock()
	if result.RevokeAll {
		a.access.clearLocked()
	} else {
		for _, accountID := range result.RevokeAccounts {
			a.access.revokeAccountLocked(accountID, "")
		}
	}
	a.access.mu.Unlock()
	if err != nil {
		operationProblem(w, err, 400)
		return
	}
	status := 200
	if id == "" {
		status = 201
	}
	jsonReply(w, status, result.Account)
}

package httpapi

import (
	"crypto/subtle"
	"net"
	"net/http"
	"strconv"
	"strings"

	"awg-panel/internal/model"
)

func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	policy := policyFor(r)
	if policy.limitTransfer {
		// Bound archive buffers and cryptographic work before reading the request body.
		select {
		case a.transferGate <- struct{}{}:
			defer func() { <-a.transferGate }()
		default:
			w.Header().Set("Retry-After", "5")
			problem(w, 429, "Configuration transfer is busy; try again shortly")
			return
		}

	}
	if policy.exclusive {
		a.configMu.Lock()
		defer a.configMu.Unlock()
	} else {
		a.configMu.RLock()
		defer a.configMu.RUnlock()
	}
	if a.secure(r) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' blob:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("Cache-Control", "no-store")
	ip := peerIP(r)
	claimed := a.requestIP(r)
	if (model.IsVPN(ip) && !a.service.Home(ip)) || (model.IsVPN(claimed) && !a.service.Home(claimed)) || (!model.IsVPN(ip) && a.config.ExternalBind == "") {
		problem(w, 403, "Panel access is restricted to home devices")
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		a.static(w, r)
		return
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		origin := normalizeOrigin(r.Header.Get("Origin"))
		if origin == "" || !a.origins[origin] || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			problem(w, 403, "Request origin is not allowed")
			return
		}
	}
	if r.URL.Path == "/api/login" && r.Method == "POST" {
		a.login(w, r)
		return
	}
	if r.URL.Path == "/api/login/verify" && r.Method == "POST" {
		a.verifyLogin(w, r)
		return
	}
	sess, ok := a.current(r)
	if !ok {
		problem(w, 401, "Authentication required")
		return
	}
	if sess.Secure && !a.secure(r) {
		problem(w, 403, "HTTPS is required for this session")
		return
	}
	if ((r.Method != "GET" && r.Method != "HEAD") || policy.confirmation) && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(sess.CSRF)) != 1 {
		problem(w, 403, "Invalid CSRF token")
		return
	}
	if policy.superadmin && sess.Role != "superadmin" {
		problem(w, 403, "Superadministrator access required")
		return
	}
	if policy.confirmation && !a.confirmAction(w, r, sess) {
		return
	}
	switch {
	case r.URL.Path == "/api/network-status" && r.Method == "GET":
		result, err := a.service.ApplicationStatusFor(sess.AccountID)
		if err != nil {
			operationProblem(w, err, 400)
			return
		}
		jsonReply(w, 200, result)
	case r.URL.Path == "/api/network-reapply" && r.Method == "POST":
		var input struct {
			Confirm bool `json:"confirm"`
		}
		if !decode(w, r, &input) {
			return
		}
		if !input.Confirm {
			problem(w, 400, "Confirm reapplying the saved configuration; VPN connections may be interrupted")
			return
		}
		if err := a.service.Reapply(r.Context(), sess.AccountID); err != nil {
			operationProblem(w, err, 400)
			return
		}
		result, err := a.service.ApplicationStatusFor(sess.AccountID)
		if err != nil {
			operationProblem(w, err, 400)
			return
		}
		jsonReply(w, 200, result)
	case r.URL.Path == "/api/transfer" || strings.HasPrefix(r.URL.Path, "/api/transfer/"):
		a.transfer(w, r, sess)
	case r.URL.Path == "/api/account/sessions" && r.Method == "DELETE":
		a.revokeSessions(w, r, sess, sess.AccountID)
	case r.URL.Path == "/api/account/totp" || strings.HasPrefix(r.URL.Path, "/api/account/totp/"):
		a.mfa(w, r, sess)
	case r.URL.Path == "/api/accounts" || strings.HasPrefix(r.URL.Path, "/api/accounts/"):
		a.accounts(w, r, sess)
	case r.URL.Path == "/api/audit" && r.Method == "GET":
		entries, err := a.service.AuditFor(sess.AccountID)
		if err != nil {
			problem(w, 500, "Audit could not be read")
			return
		}
		jsonReply(w, 200, entries)
	case r.URL.Path == "/api/key-policy":
		a.keyPolicy(w, r, sess)
	case r.URL.Path == "/api/keys/stored" && r.Method == "DELETE":
		a.purgeKeys(w, r, sess)
	case r.URL.Path == "/api/addresses" && r.Method == "GET":
		result, err := a.service.AddressesFor(sess.AccountID)
		if err != nil {
			operationProblem(w, err, 400)
			return
		}
		jsonReply(w, 200, result)
	case r.URL.Path == "/api/addresses" && r.Method == "PUT":
		a.changeAddresses(w, r, sess)
	case r.URL.Path == "/api/account/password" && r.Method == "PUT":
		a.changePassword(w, r)
	case r.URL.Path == "/api/settings" && r.Method == "GET":
		result, err := a.service.SettingsFor(sess.AccountID)
		if err != nil {
			operationProblem(w, err, 400)
			return
		}
		jsonReply(w, 200, result)
	case r.URL.Path == "/api/settings" && r.Method == "PUT":
		var next model.Settings
		if !decode(w, r, &next) {
			return
		}
		if err := next.Validate(); err != nil {
			problem(w, 400, err.Error())
			return
		}
		result, err := a.service.UpdateSettings(sess.AccountID, next)
		if err != nil {
			operationProblem(w, err, 400)
			return
		}
		jsonReply(w, 200, result)
	case r.URL.Path == "/api/session" && r.Method == "GET":
		preferences, err := a.service.SessionPreferencesFor(sess.AccountID)
		if err != nil {
			operationProblem(w, err, 400)
			return
		}
		jsonReply(w, 200, map[string]any{"accountId": sess.AccountID, "login": sess.Login, "role": sess.Role, "csrf": sess.CSRF, "ipv6": a.service.IPv6Enabled(), "endpoint": net.JoinHostPort(a.config.Host, strconv.Itoa(a.config.Port)), "serverName": preferences.ServerName, "retainKeys": preferences.RetainKeys})
	case r.URL.Path == "/api/logout" && r.Method == "POST":
		c, _ := r.Cookie("awg_session")
		a.access.mu.Lock()
		a.access.revokeSessionLocked(c.Value)
		a.access.mu.Unlock()
		a.cookie(w, r, "", -1)
		jsonReply(w, 200, map[string]bool{"ok": true})
	case r.URL.Path == "/api/peers" && r.Method == "GET":
		list, err := a.service.ListFor(sess.AccountID)
		if err != nil {
			problem(w, 500, "Devices could not be read")
			return
		}
		jsonReply(w, 200, list)
	case r.URL.Path == "/api/peers" && r.Method == "POST":
		var v struct {
			OwnerID   string `json:"ownerId"`
			PublicKey string `json:"publicKey"`
			KeySource string `json:"keySource"`
			Name      string `json:"name"`
			Group     string `json:"group"`
		}
		if !decode(w, r, &v) {
			return
		}
		if v.PublicKey != "" || v.KeySource != "" {
			issued, err := a.service.IssuePublic(r.Context(), sess.AccountID, v.OwnerID, v.Name, v.Group, v.PublicKey, v.KeySource)
			if err != nil {
				issuanceProblem(w, err)
				return
			}
			jsonReply(w, 201, issued)
			return
		}
		issued, err := a.service.IssueFor(r.Context(), sess.AccountID, v.OwnerID, "", v.Name, v.Group, "")
		if err != nil {
			issuanceProblem(w, err)
			return
		}
		issuanceReply(w, 201, issued)
	case strings.HasPrefix(r.URL.Path, "/api/peers/"):
		a.peer(w, r, sess)
	default:
		problem(w, 404, "Endpoint not found")
	}
}

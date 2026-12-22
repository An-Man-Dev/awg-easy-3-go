package httpapi

import (
	"bytes"
	"crypto/subtle"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"awg-panel/internal/model"
)

func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	policy := policyFor(r)
	var archive *archiveIO
	if policy.limitTransfer {
		// Check headers before reserving the only archive buffer. Repeat the
		// checks under the exclusive lock after the upload, in case of revocation.
		if !a.admitTransfer(w, r) {
			return
		}
		// Bound archive buffers and cryptographic work before reading the request body.
		select {
		case a.transferGate <- struct{}{}:
			defer func() { <-a.transferGate }()
		default:
			w.Header().Set("Retry-After", "5")
			problem(w, 429, "Configuration transfer is busy; try again shortly")
			return
		}

		// Only authenticated transfers get a longer deadline for slow links.
		controller := http.NewResponseController(w)
		_ = controller.SetWriteDeadline(time.Now().Add(4 * time.Minute))
		var err error
		archive, err = newArchiveIO(a.service.ArchiveDirectory())
		if err != nil {
			problem(w, 503, "Temporary archive storage unavailable")
			return
		}
		defer archive.file.Close()
		if r.URL.Path != "/api/transfer/export" {
			_ = controller.SetReadDeadline(time.Now().Add(3 * time.Minute))
			defer r.Body.Close()
			metadata, err := archive.receive(r)
			defer clear(metadata)
			if err != nil {
				problem(w, 400, "Invalid or incomplete archive upload")
				return
			}
		}
	}
	// Read bounded input before taking the admission lock. A slow client must
	// never hold up session revocation or unrelated API requests.
	if strings.HasPrefix(r.URL.Path, "/api/") && r.Body != nil && (archive == nil || archive.upload == nil) {
		limit := int64(8192)
		original := r.Body
		defer original.Close()
		body, err := io.ReadAll(io.LimitReader(original, limit+1))
		defer clear(body)
		if err != nil || int64(len(body)) > limit {
			problem(w, 400, "Invalid or oversized request body")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	response := &bufferedResponse{header: make(http.Header)}
	static := false
	func() {
		if policy.exclusive {
			a.configMu.Lock()
			defer a.configMu.Unlock()
		} else {
			a.configMu.RLock()
			defer a.configMu.RUnlock()
		}
		if !a.admit(response, r) {
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			static = true
			return
		}
		a.serveAPI(response, r, archive)
	}()
	// Authentication and mutations are serialized through response preparation,
	// not delivery. Revocation does not cancel responses already authorized.
	defer clear(response.body.Bytes())
	for key, values := range response.header {
		w.Header()[key] = values
	}
	if static {
		a.static(w, r)
		return
	}
	if archive != nil && archive.download {
		_, _ = io.Copy(w, archive.file)
		return
	}
	if response.status != 0 {
		w.WriteHeader(response.status)
	}
	_, _ = w.Write(response.body.Bytes())
}

func (a *API) admit(w http.ResponseWriter, r *http.Request) bool {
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
		return false
	}
	return true
}

func (a *API) admitTransfer(w http.ResponseWriter, r *http.Request) bool {
	reply := &bufferedResponse{header: w.Header()}
	allowed := func() bool {
		a.configMu.RLock()
		defer a.configMu.RUnlock()
		if !a.admit(reply, r) || !a.validOrigin(reply, r) {
			return false
		}
		_, ok := a.authorize(reply, r, policyFor(r))
		return ok
	}()
	if !allowed {
		w.WriteHeader(reply.status)
		_, _ = w.Write(reply.body.Bytes())
	}
	return allowed
}

func (a *API) validOrigin(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != "GET" && r.Method != "HEAD" {
		origin := normalizeOrigin(r.Header.Get("Origin"))
		if origin == "" || !a.origins[origin] || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			problem(w, 403, "Request origin is not allowed")
			return false
		}
	}
	return true
}

func (a *API) authorize(w http.ResponseWriter, r *http.Request, policy requestPolicy) (session, bool) {
	sess, ok := a.current(r)
	if !ok {
		problem(w, 401, "Authentication required")
		return session{}, false
	}
	if sess.Secure && !a.secure(r) {
		problem(w, 403, "HTTPS is required for this session")
		return session{}, false
	}
	if ((r.Method != "GET" && r.Method != "HEAD") || policy.confirmation) && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(sess.CSRF)) != 1 {
		problem(w, 403, "Invalid CSRF token")
		return session{}, false
	}
	if (policy.superadmin || policy.limitTransfer) && sess.Role != "superadmin" {
		problem(w, 403, "Superadministrator access required")
		return session{}, false
	}
	return sess, true
}

func (a *API) serveAPI(w http.ResponseWriter, r *http.Request, archive *archiveIO) {
	policy := policyFor(r)
	if !a.validOrigin(w, r) {
		return
	}
	if r.URL.Path == "/api/login" && r.Method == "POST" {
		a.login(w, r)
		return
	}
	if r.URL.Path == "/api/login/verify" && r.Method == "POST" {
		a.verifyLogin(w, r)
		return
	}
	sess, ok := a.authorize(w, r, policy)
	if !ok {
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
		a.transfer(w, r, sess, archive)
	case r.URL.Path == "/api/account/sessions" && r.Method == "DELETE":
		a.revokeSessions(w, r, sess, sess.AccountID)
	case r.URL.Path == "/api/account/totp" || strings.HasPrefix(r.URL.Path, "/api/account/totp/"):
		a.mfa(w, r, sess)
	case r.URL.Path == "/api/accounts" || strings.HasPrefix(r.URL.Path, "/api/accounts/"):
		a.accounts(w, r, sess)
	case r.URL.Path == "/api/audit" && r.Method == "GET":
		var before int64
		if raw := r.URL.Query().Get("before"); raw != "" {
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || id <= 0 {
				problem(w, 400, "Invalid audit cursor")
				return
			}
			before = id
		}
		entries, err := a.service.AuditPageFor(sess.AccountID, before)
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

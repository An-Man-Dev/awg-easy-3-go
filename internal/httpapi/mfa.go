package httpapi

import (
	"awg-panel/internal/model"
	"awg-panel/internal/service"
	"awg-panel/internal/store"
	"encoding/base64"
	"errors"
	qrcode "github.com/skip2/go-qrcode"
	"net/http"
	"strings"
	"time"
)

type loginChallenge struct {
	AccountID string
	Revision  int64
	Expires   time.Time
	IP        string
	Secure    bool
	Attempts  int
}
type enrollment struct {
	AccountID, Secret string
	Revision          int64
	Expires           time.Time
}

func (a *API) challengeCookie(w http.ResponseWriter, r *http.Request, token string, age int) {
	http.SetCookie(w, &http.Cookie{Name: "awg_challenge", Value: token, Path: "/api/login", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: a.secure(r), MaxAge: age})
}
func (a *API) beginChallenge(w http.ResponseWriter, r *http.Request, account service.Identity) {
	a.access.mu.Lock()
	defer a.access.mu.Unlock()
	a.access.pruneMFALocked()
	if old, err := r.Cookie("awg_challenge"); err == nil {
		delete(a.access.challenges, old.Value)
	}
	count := 0
	for _, c := range a.access.challenges {
		if c.AccountID == account.ID {
			count++
		}
	}
	if len(a.access.challenges) >= 128 || count >= 4 {
		problem(w, 429, "Too many pending sign-ins; try again in 5 minutes")
		return
	}
	if old, err := r.Cookie("awg_session"); err == nil {
		a.access.revokeSessionLocked(old.Value)
	}
	token := model.Random(32)
	a.access.challenges[token] = loginChallenge{AccountID: account.ID, Revision: account.Revision, Expires: time.Now().Add(5 * time.Minute), IP: a.requestIP(r).String(), Secure: a.secure(r)}
	a.cookie(w, r, "", -1)
	a.challengeCookie(w, r, token, 300)
	jsonReply(w, 200, map[string]any{"mfaRequired": true, "expiresIn": 300})
}
func mfaProblem(w http.ResponseWriter, err error, login bool) {
	if errors.Is(err, store.ErrMFARate) {
		w.Header().Set("Retry-After", "300")
		problem(w, 429, store.ErrMFARate.Error())
		return
	}
	if errors.Is(err, store.ErrMFAInvalid) {
		status := 400
		if login {
			status = 401
		}
		problem(w, status, store.ErrMFAInvalid.Error())
		return
	}
	if errors.Is(err, store.ErrCredentialsChanged) {
		problem(w, 409, "Account security changed; sign in again")
		return
	}
	if errors.Is(err, store.ErrMFADisabled) {
		problem(w, 409, "Two-factor authentication is not enabled; sign in again")
		return
	}
	operationProblem(w, err, 400)
}
func (a *API) verifyLogin(w http.ResponseWriter, r *http.Request) {
	if !a.allowed(a.requestIP(r).String()) {
		w.Header().Set("Retry-After", "30")
		problem(w, 429, "Too many login attempts; try again later")
		return
	}
	var v struct {
		Code string `json:"code"`
	}
	if !decode(w, r, &v) {
		return
	}
	cookie, err := r.Cookie("awg_challenge")
	if err != nil {
		problem(w, 401, "Sign-in expired; start again with your password")
		return
	}
	a.access.mu.Lock()
	a.access.pruneMFALocked()
	c, ok := a.access.challenges[cookie.Value]
	if !ok || c.IP != a.requestIP(r).String() || (c.Secure && !a.secure(r)) || c.Attempts >= 5 {
		a.access.mu.Unlock()
		problem(w, 401, "Sign-in expired; start again with your password")
		return
	}
	c.Attempts++
	a.access.challenges[cookie.Value] = c
	a.access.mu.Unlock()
	// SQLite commits the replay counter or consumed recovery code before a session
	// can be created. Account revisions invalidate pre-password-reset challenges.
	if err = a.security.VerifyLoginCode(c.AccountID, c.Revision, strings.TrimSpace(v.Code), time.Now()); err != nil {
		if c.Attempts >= 5 || errors.Is(err, store.ErrCredentialsChanged) || errors.Is(err, store.ErrMFADisabled) {
			a.access.mu.Lock()
			delete(a.access.challenges, cookie.Value)
			a.access.mu.Unlock()
			a.challengeCookie(w, r, "", -1)
		}
		mfaProblem(w, err, true)
		return
	}
	a.access.mu.Lock()
	_, ok = a.access.challenges[cookie.Value]
	delete(a.access.challenges, cookie.Value)
	a.access.mu.Unlock()
	if !ok {
		problem(w, 401, "Sign-in already completed; start again")
		return
	}
	a.challengeCookie(w, r, "", -1)
	a.newSession(w, r, c.AccountID)
}
func (a *API) mfa(w http.ResponseWriter, r *http.Request, sess session) {
	if r.Method == "GET" && r.URL.Path == "/api/account/totp" {
		status, err := a.security.Status(sess.AccountID)
		if err != nil {
			mfaProblem(w, err, false)
			return
		}
		jsonReply(w, 200, status)
		return
	}
	if r.Method != "POST" && r.Method != "DELETE" {
		problem(w, 405, "Method not allowed")
		return
	}
	cookie, _ := r.Cookie("awg_session")
	if r.Method == "DELETE" && r.URL.Path == "/api/account/totp/setup" {
		a.access.mu.Lock()
		delete(a.access.enrollments, cookie.Value)
		a.access.mu.Unlock()
		jsonReply(w, 200, map[string]bool{"ok": true})
		return
	}
	var v struct {
		Password string `json:"password"`
		Code     string `json:"code"`
		Confirm  bool   `json:"confirm"`
	}
	if !decode(w, r, &v) {
		return
	}
	if !a.allowed(a.requestIP(r).String()) {
		w.Header().Set("Retry-After", "30")
		problem(w, 429, "Too many security attempts; try again later")
		return
	}
	account, err := a.security.Current(sess.AccountID)
	if err != nil {
		mfaProblem(w, err, false)
		return
	}
	if r.Method == "POST" && r.URL.Path == "/api/account/totp/confirm" {
		a.access.mu.Lock()
		a.access.pruneMFALocked()
		pending, ok := a.access.enrollments[cookie.Value]
		a.access.mu.Unlock()
		if !ok || pending.AccountID != account.ID || pending.Revision != account.Revision {
			problem(w, 409, "Setup expired or account changed; start setup again")
			return
		}
		codes, e := a.security.EnableMFA(account.ID, pending.Revision, pending.Secret, strings.TrimSpace(v.Code), time.Now())
		if e != nil {
			mfaProblem(w, e, false)
			return
		}
		a.access.mu.Lock()
		a.access.revokeAccountLocked(account.ID, cookie.Value)
		a.access.mu.Unlock()
		jsonReply(w, 200, map[string]any{"enabled": true, "recoveryCodes": codes})
		return
	}

	if r.Method == "POST" && r.URL.Path == "/api/account/totp/setup" {
		setup, e := a.security.BeginMFA(account.ID, service.Proof{Password: v.Password, Code: v.Code})
		if e != nil {
			mfaProblem(w, e, false)
			return
		}
		secret, uri := setup.Secret, setup.URI
		png, e := qrcode.Encode(uri, qrcode.Medium, 384)
		if e != nil {
			mfaProblem(w, e, false)
			return
		}
		a.access.mu.Lock()
		a.access.pruneMFALocked()
		a.access.enrollments[cookie.Value] = enrollment{AccountID: account.ID, Revision: setup.Revision, Secret: secret, Expires: time.Now().Add(5 * time.Minute)}
		a.access.mu.Unlock()
		jsonReply(w, 200, map[string]any{"secret": secret, "uri": uri, "qr": base64.StdEncoding.EncodeToString(png), "expiresIn": 300})
		return
	}
	disable := r.Method == "DELETE" && r.URL.Path == "/api/account/totp"
	if !disable && !(r.Method == "POST" && r.URL.Path == "/api/account/totp/recovery-codes") {
		problem(w, 404, "Endpoint not found")
		return
	}
	if !v.Confirm {
		problem(w, 400, "Confirm this security change")
		return
	}
	codes, err := a.security.ManageMFA(account.ID, service.Proof{Password: v.Password, Code: v.Code}, disable, time.Now())
	if err != nil {
		mfaProblem(w, err, false)
		return
	}
	a.access.mu.Lock()
	a.access.revokeAccountLocked(account.ID, cookie.Value)
	a.access.mu.Unlock()
	jsonReply(w, 200, map[string]any{"enabled": !disable, "recoveryCodes": codes})
}
func (a *API) revokeSessions(w http.ResponseWriter, r *http.Request, sess session, id string) {
	if err := a.security.RevokeSessions(sess.AccountID, id); err != nil {
		mfaProblem(w, err, false)
		return
	}
	a.access.mu.Lock()
	a.access.revokeAccountLocked(id, "")
	a.access.mu.Unlock()
	if id == sess.AccountID {
		a.cookie(w, r, "", -1)
	}
	jsonReply(w, 200, map[string]bool{"ok": true})
}

func (a *API) adminResetMFA(w http.ResponseWriter, r *http.Request, sess session, id string) {
	if err := a.security.CanResetMFA(sess.AccountID, id); err != nil {
		mfaProblem(w, err, false)
		return
	}
	var v struct {
		Password string `json:"password"`
		Code     string `json:"code"`
		Confirm  bool   `json:"confirm"`
	}
	if !decode(w, r, &v) {
		return
	}
	if !v.Confirm {
		problem(w, 400, "Confirm that this account will lose its second factor and saved recovery codes")
		return
	}
	if !a.allowed(a.requestIP(r).String()) {
		w.Header().Set("Retry-After", "30")
		problem(w, 429, "Too many security attempts; try again later")
		return
	}
	if err := a.security.ResetMFA(sess.AccountID, id, service.Proof{Password: v.Password, Code: v.Code}, time.Now()); err != nil {
		mfaProblem(w, err, false)
		return
	}
	a.access.mu.Lock()
	a.access.revokeAccountLocked(id, "")
	a.access.mu.Unlock()
	if id == sess.AccountID {
		a.cookie(w, r, "", -1)
	}
	jsonReply(w, 200, map[string]bool{"ok": true})
}

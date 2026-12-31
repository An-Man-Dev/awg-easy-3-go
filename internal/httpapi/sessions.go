package httpapi

import (
	"awg-panel/internal/service"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"awg-panel/internal/model"
)

const (
	maxSessions        = 128
	maxAccountSessions = 8
	sessionLifetime    = 12 * time.Hour
)

func (a *API) cookie(w http.ResponseWriter, r *http.Request, token string, age int) {
	http.SetCookie(w, &http.Cookie{Name: "awg_session", Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: a.secure(r), MaxAge: age})
}

func (a *API) current(r *http.Request) (session, bool) {
	c, err := r.Cookie("awg_session")
	if err != nil {
		return session{}, false
	}
	a.access.mu.Lock()
	defer a.access.mu.Unlock()
	s, ok := a.access.sessions[c.Value]
	if !ok || time.Now().After(s.Expires) {
		a.access.revokeSessionLocked(c.Value)
		return session{}, false
	}
	account, err := a.security.Current(s.AccountID)
	if err != nil {
		a.access.revokeSessionLocked(c.Value)
		return session{}, false
	}
	s.Role = account.Role
	s.Login = account.Login
	return s, true
}

func refill(b bucket, now time.Time, capacity, perSecond float64) bucket {
	if b.Last.IsZero() {
		b.Tokens = capacity
	} else {
		b.Tokens += now.Sub(b.Last).Seconds() * perSecond
		if b.Tokens > capacity {
			b.Tokens = capacity
		}
	}
	b.Last = now
	return b
}

type attemptPool struct {
	limits map[string]bucket
	global bucket
}

// A rejected request must not allocate a new IP slot. A fully replenished
// bucket is equivalent to an absent one, so pruning preserves throttling.
func (pool *attemptPool) allow(ip netip.Addr, now time.Time) bool {
	const burst, interval = 5, 30 * time.Second
	pool.global = refill(pool.global, now, 10, 1)
	if pool.global.Tokens < 1 {
		return false
	}
	key := ip.String()
	b := refill(pool.limits[key], now, burst, 1/interval.Seconds())
	if b.Tokens < 1 {
		return false
	}
	if pool.limits == nil {
		pool.limits = make(map[string]bucket)
	}
	if len(pool.limits) >= 4096 {
		for k, old := range pool.limits {
			if now.Sub(old.Last) >= burst*interval {
				delete(pool.limits, k)
			}
		}
		if _, ok := pool.limits[key]; !ok && len(pool.limits) >= 4096 {
			return false
		}
	}
	pool.global.Tokens--
	b.Tokens--
	pool.limits[key] = b
	return true
}

// Only the actual tunnel peer gets the VPN reserve. Forwarded addresses
// cannot claim it. Keep the full address for MFA challenge binding.
func (a *API) allowAttempt(r *http.Request, login bool) bool {
	ip := a.requestIP(r)
	vpn := model.IsVPN(peerIP(r))
	if ip.Is6() && !vpn {
		ip = netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	a.access.mu.Lock()
	defer a.access.mu.Unlock()
	pool := &a.access.authenticated
	if login {
		pool = &a.access.publicLogin
		if vpn {
			pool = &a.access.vpnLogin
		}
	}
	return pool.allow(ip, time.Now())
}

func (a *API) login(w http.ResponseWriter, r *http.Request) {
	if !a.allowAttempt(r, true) {
		w.Header().Set("Retry-After", "30")
		problem(w, 429, "Too many login attempts; try again later")
		return
	}
	var v struct {
		Login    string `json:"login"`
		Password string `json:"password"`
	}
	if !decode(w, r, &v) {
		return
	}
	if len(v.Password) > 256 {
		codedProblem(w, 401, "invalidPassword", "Invalid password")
		return
	}
	gate := a.externalLoginGate
	if model.IsVPN(peerIP(r)) {
		gate = a.vpnLoginGate
	}
	select {
	case gate <- struct{}{}:
		defer func() { <-gate }()
	default:
		problem(w, 429, "Login is busy; try again shortly")
		return
	}
	// The outer read lock protects admission and publication, not PBKDF2.
	finish := func() func() (service.Identity, error) {
		a.configMu.RUnlock()
		defer a.configMu.RLock()
		return a.security.PrepareLogin(v.Login, v.Password)
	}()
	if !a.admit(w, r) || !a.validOrigin(w, r) {
		return
	}
	account, err := finish()
	if err != nil {
		if !errors.Is(err, service.ErrInvalidLogin) {
			problem(w, 503, "Sign-in temporarily unavailable")
			return
		}
		codedProblem(w, 401, "invalidCredentials", "Invalid login or password")
		return
	}
	if account.TOTPEnabled {
		a.beginChallenge(w, r, account)
		return
	}
	a.newSession(w, r, account.ID)
}

func (a *API) newSession(w http.ResponseWriter, r *http.Request, accountID string) {
	a.access.mu.Lock()
	defer a.access.mu.Unlock()
	if err := a.admitSessionLocked(w, r, accountID, func() error { return a.security.LoginSucceeded(accountID) }); err != nil {
		problem(w, 503, "Sign-in temporarily unavailable")
	}
}

// Hold access.mu from capacity check through verification and publication.
// The verifier commits the success event and any consumed factor atomically.
func (a *API) admitSessionLocked(w http.ResponseWriter, r *http.Request, accountID string, verify func() error) error {
	token := model.Random(32)
	s := session{AccountID: accountID, CSRF: model.Random(32), Expires: time.Now().Add(sessionLifetime), Secure: a.secure(r)}

	for k, old := range a.access.sessions {
		if time.Now().After(old.Expires) {
			a.access.revokeSessionLocked(k)
		}
	}
	// Replacing a cookie or the oldest session of this account frees a slot
	// before applying the global limit. Switching accounts also revokes the presented cookie on success.
	previous, replace := "", ""
	if old, err := r.Cookie("awg_session"); err == nil {
		if existing, ok := a.access.sessions[old.Value]; ok {
			previous = old.Value
			if existing.AccountID == accountID {
				replace = old.Value
			}
		}
	}
	count, oldest := 0, ""
	hasAdmin := accountID == model.BootstrapAccountID
	for token, existing := range a.access.sessions {
		if token != previous && existing.AccountID == model.BootstrapAccountID {
			hasAdmin = true
		}
		if existing.AccountID != accountID {
			continue
		}
		count++
		if oldest == "" || existing.Expires.Before(a.access.sessions[oldest].Expires) {
			oldest = token
		}
	}
	if replace == "" && count >= maxAccountSessions {
		replace = oldest
	}
	// Include both revocations when switching accounts at capacity.
	total := len(a.access.sessions) + 1
	if previous != "" && previous != replace {
		total--
	}
	if replace != "" {
		total--
	}
	if total > maxSessions || (!hasAdmin && total == maxSessions) {
		problem(w, 429, "Too many active sessions")
		return nil
	}
	if err := verify(); err != nil {
		return err
	}
	if previous != "" && previous != replace {
		a.access.revokeSessionLocked(previous)
	}
	if replace != "" {
		a.access.revokeSessionLocked(replace)
	}
	if old, e := r.Cookie("awg_challenge"); e == nil {
		delete(a.access.challenges, old.Value)
	}
	a.access.sessions[token] = s

	a.cookie(w, r, token, int(sessionLifetime.Seconds()))
	jsonReply(w, 200, map[string]string{"csrf": s.CSRF})
	return nil
}

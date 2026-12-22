package httpapi

import (
	"awg-panel/internal/service"
	"errors"
	"net/http"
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

func (a *API) allowed(ip string) bool {
	a.access.mu.Lock()
	defer a.access.mu.Unlock()
	now := time.Now()
	if len(a.access.limits) >= 4096 {
		for k, b := range a.access.limits {
			if now.Sub(b.Last) > 10*time.Minute {
				delete(a.access.limits, k)
			}
		}
		if _, exists := a.access.limits[ip]; !exists && len(a.access.limits) >= 4096 {
			return false
		}
	}
	b := refill(a.access.limits[ip], now, 5, 1.0/30)
	a.access.global = refill(a.access.global, now, 10, 1)
	ok := b.Tokens >= 1 && a.access.global.Tokens >= 1
	if ok {
		b.Tokens--
		a.access.global.Tokens--
	}
	a.access.limits[ip] = b
	return ok
}

func (a *API) login(w http.ResponseWriter, r *http.Request) {
	if !a.allowed(a.requestIP(r).String()) {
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
		problem(w, 401, "Invalid password")
		return
	}
	select {
	case a.loginGate <- struct{}{}:
		defer func() { <-a.loginGate }()
	default:
		problem(w, 429, "Login is busy; try again shortly")
		return
	}
	account, err := a.security.Login(v.Login, v.Password)
	if err != nil {
		if !errors.Is(err, service.ErrInvalidLogin) {
			problem(w, 503, "Sign-in temporarily unavailable")
			return
		}
		problem(w, 401, "Invalid login or password")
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
	for token, existing := range a.access.sessions {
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
	if len(a.access.sessions) >= maxSessions && previous == "" && replace == "" {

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

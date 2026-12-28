package httpapi

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"awg-panel/internal/model"
	"awg-panel/internal/service"
)

func TestForwardedHeadersAndPublicOrigin(t *testing.T) {
	a := testAPI(t)
	r := httptest.NewRequest("GET", "/api/session", nil)
	r.RemoteAddr = "172.30.88.1:1234"
	r.Header.Add("X-Forwarded-For", "192.0.2.1")
	r.Header.Add("X-Forwarded-For", "2001:db8::5, 172.30.88.1")
	if got := a.requestIP(r).String(); got != "2001:db8::5" {
		t.Fatal(got)
	}
	r.Header.Add("X-Forwarded-Proto", "https")
	r.Header.Add("X-Forwarded-Proto", "http")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 400 || a.secure(r) {
		t.Fatal("ambiguous protocol", w.Code)
	}
	for _, origin := range []string{"http://127.0.0.1:8881", "http://localhost:8881", "http://vpn.example.com:8881"} {
		if a.origins[origin] {
			t.Fatal(origin)
		}
	}
	if !a.origins["https://panel.example.com"] || !a.origins["http://10.8.0.1:8881"] {
		t.Fatal(a.origins)
	}
	a.config.PublicOrigin = ""
	a.setOrigins()
	if !a.origins["http://localhost:8881"] {
		t.Fatal(a.origins)
	}
}

func TestIndependentAttemptPools(t *testing.T) {
	a := &API{access: newAccessState()}
	r := httptest.NewRequest("POST", "/api/login", nil)
	for i := 1; i <= 6; i++ {
		r.RemoteAddr = "[2001:db8::" + strconv.Itoa(i) + "]:1234"
		if a.allowAttempt(r, true) != (i <= 5) {
			t.Fatal("IPv6 /64 limit", i)
		}
	}
	for i := 1; i <= 5; i++ {
		r.RemoteAddr = "[2001:db8:1::" + strconv.Itoa(i) + "]:1234"
		if !a.allowAttempt(r, true) {
			t.Fatal("different /64", i)
		}
	}
	r.RemoteAddr = "192.0.2.1:1234"
	if a.allowAttempt(r, true) || len(a.access.publicLogin.limits) != 2 {
		t.Fatal("public limit or allocation")
	}
	if !a.allowAttempt(r, false) {
		t.Fatal("authenticated operation throttled by login")
	}
	r.RemoteAddr = "[fd42:8::2]:1234"
	for range 5 {
		if !a.allowAttempt(r, true) {
			t.Fatal("VPN reserve unavailable")
		}
	}
	r.RemoteAddr = "[fd42:8::3]:1234"
	if !a.allowAttempt(r, true) {
		t.Fatal("VPN clients shared a limit")
	}
}

func TestAttemptPoolPruningPreservesActiveLimit(t *testing.T) {
	now := time.Unix(500, 0)
	pool := attemptPool{limits: make(map[string]bucket)}
	for i := 0; i < 4095; i++ {
		pool.limits[strconv.Itoa(i)] = bucket{Last: now.Add(-150 * time.Second)}
	}
	active := netip.MustParseAddr("192.0.2.1")
	pool.limits[active.String()] = bucket{Last: now}
	if !pool.allow(netip.MustParseAddr("192.0.2.2"), now) || len(pool.limits) != 2 {
		t.Fatal("fully replenished entries not reclaimed")
	}
	if pool.allow(active, now.Add(29*time.Second)) || !pool.allow(active, now.Add(30*time.Second)) {
		t.Fatal("active throttle lost during pruning")
	}
}

func TestProxyCannotClaimVPNReserve(t *testing.T) {
	a := &API{access: newAccessState()}
	a.config.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("172.30.88.1/32")}
	r := httptest.NewRequest("POST", "/api/login", nil)
	r.RemoteAddr = "172.30.88.1:1234"
	r.Header.Set("X-Forwarded-For", "10.8.0.2")
	if !a.allowAttempt(r, true) || len(a.access.publicLogin.limits) != 1 || len(a.access.vpnLogin.limits) != 0 {
		t.Fatal("trusted proxy used VPN reserve")
	}
}

func TestAdminSessionReserve(t *testing.T) {
	a := &API{access: newAccessState()}
	r := httptest.NewRequest("POST", "/api/login", nil)
	for i := 0; i < maxSessions-1; i++ {
		a.access.sessions[strconv.Itoa(i)] = session{AccountID: strconv.Itoa(i / 8), Expires: time.Now().Add(time.Hour)}
	}
	admit := func(account string, want int) *http.Cookie {
		t.Helper()
		w := httptest.NewRecorder()
		verified := false
		err := a.admitSessionLocked(w, r, account, func() error { verified = true; return nil })
		if err != nil || w.Code != want || verified != (want == 200) {
			t.Fatal(err, w.Code, verified)
		}
		if want == 200 {
			return w.Result().Cookies()[0]
		}
		return nil
	}
	admit("user", 429)
	admin := admit(model.BootstrapAccountID, 200)
	r.AddCookie(admin)
	admit("user", 429)
	if len(a.access.sessions) != maxSessions || a.access.sessions[admin.Value].AccountID != model.BootstrapAccountID {
		t.Fatal("lost admin session")
	}
}

func TestAdminChallengeReserve(t *testing.T) {
	a := &API{access: newAccessState()}
	r := httptest.NewRequest("POST", "/api/login", nil)
	for i := 0; i < maxSessions-1; i++ {
		a.access.challenges[strconv.Itoa(i)] = loginChallenge{AccountID: strconv.Itoa(i / 4), Expires: time.Now().Add(time.Minute)}
	}
	w := httptest.NewRecorder()
	a.beginChallenge(w, r, service.Identity{ID: "another"})
	if w.Code != 429 {
		t.Fatal("last challenge granted to ordinary account")
	}
	w = httptest.NewRecorder()
	a.beginChallenge(w, r, service.Identity{ID: model.BootstrapAccountID})
	if w.Code != 200 {
		t.Fatal("no room for admin challenge")
	}
}

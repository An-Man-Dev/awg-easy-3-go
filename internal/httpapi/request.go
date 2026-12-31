package httpapi

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

func (a *API) setOrigins() {
	a.origins = map[string]bool{}
	hosts := []string{"10.8.0.1"}
	if a.config.PublicOrigin == "" {
		hosts = append(hosts, a.config.Host)
	}
	for _, host := range hosts {
		a.origins["http://"+net.JoinHostPort(host, strconv.Itoa(a.config.PanelPort))] = true
	}
	if a.service.IPv6Enabled() {
		a.origins["http://"+net.JoinHostPort("fd42:8::1", strconv.Itoa(a.config.PanelPort))] = true
	}
	if a.config.PublicOrigin != "" {
		a.origins[a.config.PublicOrigin] = true
	}
	if a.config.ExternalBind != "" && a.config.PublicOrigin == "" {
		_, p, _ := net.SplitHostPort(a.config.ExternalBind)
		a.origins["http://"+net.JoinHostPort(a.config.Host, p)] = true
		a.origins["http://127.0.0.1:"+p] = true
		a.origins["http://localhost:"+p] = true
	}
	normalized := make(map[string]bool, len(a.origins))
	for origin := range a.origins {
		normalized[normalizeOrigin(origin)] = true
	}
	a.origins = normalized
}

func normalizeOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	host := strings.ToLower(u.Host)
	if (u.Scheme == "http" && u.Port() == "80") || (u.Scheme == "https" && u.Port() == "443") {
		host = strings.ToLower(u.Hostname())
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
	}
	return u.Scheme + "://" + host
}

func peerIP(r *http.Request) netip.Addr {
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip, _ := netip.ParseAddr(h)
	return ip.Unmap()
}

func (a *API) trusted(ip netip.Addr) bool {
	for _, p := range a.config.TrustedProxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (a *API) requestIP(r *http.Request) netip.Addr {
	ip := peerIP(r)
	if !a.trusted(ip) {
		return ip
	}
	// Walk right-to-left, stopping at the first untrusted hop. Never trust arbitrary XFF.
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		next, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil || next.Zone() != "" {
			return ip
		}
		ip = next.Unmap()
		if !a.trusted(ip) {
			return ip
		}
	}
	return ip
}

func (a *API) secure(r *http.Request) bool {
	proto := r.Header.Values("X-Forwarded-Proto")
	return r.TLS != nil || (a.trusted(peerIP(r)) && len(proto) == 1 && proto[0] == "https")
}

func jsonReply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// Keep the original error text for existing API clients.
func codedProblem(w http.ResponseWriter, status int, code, message string) {
	jsonReply(w, status, map[string]string{"code": code, "error": message})
}

func problem(w http.ResponseWriter, status int, message string) {
	jsonReply(w, status, map[string]string{"error": message})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	return decodeLimit(w, r, v, 8192)
}

func decodeLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		problem(w, 415, "Content-Type must be application/json")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		problem(w, 400, "Invalid JSON request")
		return false
	}
	if d.Decode(new(any)) != io.EOF {
		problem(w, 400, "Only one JSON object is allowed")
		return false
	}
	return true
}

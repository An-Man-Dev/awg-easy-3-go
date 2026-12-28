package httpapi

import (
	"net/http"
	"strings"
)

// requestPolicy describes transport-level protection, not object-level access.
// Account/device ownership is still checked by the handler and service.
// Keep this decision independent of session state: locking precedes authentication.
type requestPolicy struct {
	exclusive     bool
	limitTransfer bool
	superadmin    bool
	confirmation  bool
}

func policyFor(r *http.Request) requestPolicy {
	path := r.URL.Path
	mutation := r.Method != http.MethodGet && r.Method != http.MethodHead
	accountSecurity := strings.HasPrefix(path, "/api/account/") && mutation
	accounts := (path == "/api/accounts" || strings.HasPrefix(path, "/api/accounts/")) && mutation
	addresses := path == "/api/addresses" && r.Method == http.MethodPut
	// All transfer requests hold the configuration lock, including previews.
	transfer := strings.HasPrefix(path, "/api/transfer")
	policy := requestPolicy{
		exclusive:     transfer || accountSecurity || accounts || addresses,
		limitTransfer: strings.HasPrefix(path, "/api/transfer/") && r.Method == http.MethodPost,
		confirmation:  actionNeedsProof(r),
	}
	switch r.URL.Path {
	case "/api/settings", "/api/addresses", "/api/key-policy", "/api/keys/stored", "/api/audit", "/api/network-status", "/api/network-reapply":
		policy.superadmin = true
	}
	return policy
}

// Credential, MFA and transfer handlers verify inside their own operation.
// Settings require a comparison with the saved revision in changeSettings.
// Everything here requires a fresh proof attached to this exact request, never
// a reusable elevated session or a confirmation token shared by operations.
func actionNeedsProof(r *http.Request) bool {
	p := r.URL.Path
	if strings.HasPrefix(p, "/api/peers/") {
		if r.Method != "GET" && r.Method != "HEAD" {
			return true
		}
		return strings.HasSuffix(p, "/config") || strings.HasSuffix(p, "/link") || strings.HasSuffix(p, "/qr")
	}
	if r.Method == "GET" || r.Method == "HEAD" {
		return false
	}
	if p == "/api/accounts" || strings.HasPrefix(p, "/api/accounts/") {
		return !strings.HasSuffix(p, "/totp")
	}
	switch p {
	case "/api/addresses", "/api/key-policy", "/api/keys/stored", "/api/network-reapply", "/api/account/sessions":
		return true
	}
	return false
}

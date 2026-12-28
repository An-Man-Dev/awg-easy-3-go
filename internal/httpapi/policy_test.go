package httpapi

import (
	"net/http/httptest"
	"testing"
)

func TestRequestPolicySecurityBoundaries(t *testing.T) {
	for _, tc := range []struct {
		method, path                           string
		exclusive, transfer, superadmin, proof bool
	}{
		{"GET", "/api/settings", false, false, true, false},
		{"PUT", "/api/settings", false, false, true, false},
		{"PUT", "/api/addresses", true, false, true, true},
		{"POST", "/api/peers", false, false, false, false},
		{"GET", "/api/peers/device/config", false, false, false, true},
		{"HEAD", "/api/peers/device/config", false, false, false, true},
		{"DELETE", "/api/peers/device", false, false, false, true},
		{"POST", "/api/accounts", true, false, false, true},
		{"DELETE", "/api/accounts/owner/totp", true, false, false, false},
		{"POST", "/api/account/totp/confirm", true, false, false, false},
		{"DELETE", "/api/account/sessions", true, false, false, true},
		{"GET", "/api/transfer", true, false, false, false},
		{"POST", "/api/transfer/import", true, true, false, false},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			got := policyFor(httptest.NewRequest(tc.method, tc.path, nil))
			want := requestPolicy{exclusive: tc.exclusive, limitTransfer: tc.transfer, superadmin: tc.superadmin, confirmation: tc.proof}
			if got != want {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
	}
}

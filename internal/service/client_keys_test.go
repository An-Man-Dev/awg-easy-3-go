package service

import (
	"awg-panel/internal/model"
	"awg-panel/internal/store"
	"context"
	"encoding/base64"
	"testing"
)

func TestExternalPublicKeyValidationAndRetentionGate(t *testing.T) {
	_, public, err := model.Keys()
	if err != nil {
		t.Fatal(err)
	}
	if err = validateClientPublicKey(public); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"", "not-a-key", public + "\n", base64.StdEncoding.EncodeToString(make([]byte, 32))} {
		if err = validateClientPublicKey(key); err == nil {
			t.Fatal("invalid public key accepted")
		}
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err = st.Initialize("client-key-test-password", false, model.Addresses{Revision: 1, VPNHost: "vpn.example.com"}); err != nil {
		t.Fatal(err)
	}
	state, err := st.Load()
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: st, State: state}
	before, err := st.ImportFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	// No Network is installed: these requests must fail before applying anything.
	for _, tc := range []struct{ source, key string }{{"browser", public}, {"unknown", public}, {"external", "invalid"}} {
		if _, err = s.IssuePublic(context.Background(), model.BootstrapAccountID, "", "Guest", "guest", tc.key, tc.source); err == nil {
			t.Fatal("invalid issuance accepted")
		}
	}
	after, err := st.ImportFingerprint()
	if err != nil || before != after {
		t.Fatal("rejected issuance changed state", err)
	}
}

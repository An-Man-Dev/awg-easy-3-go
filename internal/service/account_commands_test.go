package service

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"awg-panel/internal/model"
	"awg-panel/internal/store"
)

func TestAccountCommandOwnsDefaultsScopeAndRevocation(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err = st.Initialize("command-fixture-password", false, model.Addresses{Revision: 1, VPNHost: "vpn.example.com"}); err != nil {
		t.Fatal(err)
	}
	state, err := st.Load()
	if err != nil {
		t.Fatal(err)
	}
	// These account changes do not alter any device's effective VPN state.
	s := &Service{store: st, state: state}
	ctx := context.Background()
	manager, err := s.ChangeAccount(ctx, model.BootstrapAccountID, "", AccountChange{Login: "manager", Role: "admin", Enabled: true, Password: "manager-fixture-password"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if manager.Account.DeviceLimit != model.DefaultDeviceLimit {
		t.Fatal("missing default quota")
	}
	member, err := s.ChangeAccount(ctx, manager.Account.ID, "", AccountChange{Login: "member", Role: "user", Enabled: true, Password: "member-fixture-password"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if member.Account.ManagerID != manager.Account.ID {
		t.Fatal("manager was not assigned by service")
	}
	limit := 7
	next := AccountChange{Login: "manager", Role: "admin", Enabled: true, Revision: manager.Account.Revision, DeviceLimit: &limit}
	updated, err := s.ChangeAccount(ctx, model.BootstrapAccountID, manager.Account.ID, next, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(updated.RevokeAccounts, manager.Account.ID) || !slices.Contains(updated.RevokeAccounts, member.Account.ID) {
		t.Fatal("incomplete revocation scope")
	}
	next.Revision = updated.Account.Revision
	next.DeviceLimit = nil
	next.Note = "contact"
	updated, err = s.ChangeAccount(ctx, model.BootstrapAccountID, manager.Account.ID, next, false)
	if err != nil || updated.Account.DeviceLimit != limit {
		t.Fatal("omitted quota did not preserve the saved limit", err)
	}
	if _, err = s.ChangeAccount(ctx, model.BootstrapAccountID, manager.Account.ID, next, false); !errors.Is(err, store.ErrSettingsConflict) {
		t.Fatal("stale update accepted", err)
	}
	if _, err = s.ChangeAccount(ctx, member.Account.ID, manager.Account.ID, next, false); !errors.Is(err, ErrAccess) {
		t.Fatal("user managed administrator", err)
	}
	deleted, err := s.ChangeAccount(ctx, manager.Account.ID, member.Account.ID, AccountChange{Revision: member.Account.Revision}, true)
	if err != nil || deleted.Account.ID != member.Account.ID {
		t.Fatal("deletion required editable fields", err)
	}
	if _, err = st.Account(member.Account.ID); err == nil {
		t.Fatal("deleted account remains")
	}
	// Two edits from the same revision must not silently overwrite each other.
	next.Revision = updated.Account.Revision
	outcomes := make(chan error, 2)
	for _, note := range []string{"first edit", "second edit"} {
		change := next
		change.Note = note
		go func() {
			_, err := s.ChangeAccount(ctx, model.BootstrapAccountID, manager.Account.ID, change, false)
			outcomes <- err
		}()
	}
	successes, conflicts := 0, 0
	for range 2 {
		err := <-outcomes
		if err == nil {
			successes++
		} else if errors.Is(err, store.ErrSettingsConflict) {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("successes=%d conflicts=%d", successes, conflicts)
	}

}

func TestAccountViewHasNoCredentialFields(t *testing.T) {
	view := accountView(store.Account{ID: "fixture", Login: "member", PasswordHash: "private-hash-fixture"})
	data, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "password") || strings.Contains(string(data), "private-hash-fixture") {
		t.Fatal("credentials entered account view")
	}
}

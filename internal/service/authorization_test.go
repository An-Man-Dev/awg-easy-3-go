package service

import (
	"context"
	"errors"
	"testing"

	"awg-panel/internal/config"
	"awg-panel/internal/model"
	"awg-panel/internal/network"
	"awg-panel/internal/portable"
	"awg-panel/internal/store"
)

func TestAdministrativeOperationsRequireActiveSuperadmin(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err = st.Initialize("authorization-fixture-password", false, model.Addresses{Revision: 1, VPNHost: "vpn.example.com"}); err != nil {
		t.Fatal(err)
	}
	create := func(login, role, manager string, enabled bool) store.Account {
		t.Helper()
		account, err := st.WriteAccount(model.BootstrapAccountID, store.Account{Login: login, Role: role, ManagerID: manager, Enabled: enabled, DeviceLimit: 10}, "authorization-fixture-password", false)
		if err != nil {
			t.Fatal(err)
		}
		return account
	}
	admin := create("manager", "admin", "", true)
	user := create("member", "user", admin.ID, true)
	blocked := create("blocked", "admin", "", false)
	child := create("blocked-child", "user", blocked.ID, true)
	svc, err := New(st, &network.Network{}, config.Config{Port: 51820, PanelPort: 8881})
	if err != nil {
		t.Fatal(err)
	}
	before, err := st.ImportFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	operations := []struct {
		name string
		run  func(string) error
	}{
		{"settings read", func(actor string) error { _, e := svc.SettingsFor(actor); return e }},
		{"settings write", func(actor string) error { _, e := svc.UpdateSettings(actor, model.Settings{}); return e }},
		{"addresses read", func(actor string) error { _, e := svc.AddressesFor(actor); return e }},
		{"addresses write", func(actor string) error { _, e := svc.UpdateAddresses(ctx, actor, model.Addresses{}); return e }},
		{"key policy read", func(actor string) error { _, e := svc.KeyPolicyFor(actor); return e }},
		{"key policy write", func(actor string) error { _, e := svc.UpdateKeyPolicy(actor, model.KeyPolicy{}); return e }},
		{"purge keys", func(actor string) error { _, e := svc.PurgeKeys(actor, 0, ""); return e }},
		{"network status", func(actor string) error { _, e := svc.ApplicationStatusFor(actor); return e }},
		{"network reapply", func(actor string) error { return svc.Reapply(ctx, actor) }},
		{"audit", func(actor string) error { _, e := svc.AuditFor(actor); return e }},
		{"transfer info", func(actor string) error { _, _, e := svc.TransferInfo(actor); return e }},
		{"archive export", func(actor string) error {
			_, e := svc.ExportArchive(actor, true, "password", "export-fixture-password")
			return e
		}},
		{"import inspection", func(actor string) error { _, _, e := svc.InspectImport(actor); return e }},
		{"import preview", func(actor string) error { _, _, e := svc.PreviewImport(actor, portable.Snapshot{}); return e }},
		{"import check", func(actor string) error { _, e := svc.CheckImport(actor, portable.Snapshot{}); return e }},
		{"full import", func(actor string) error { return svc.ImportArchive(ctx, actor, portable.Snapshot{}, "") }},
		{"selective import", func(actor string) error {
			_, e := svc.ImportSelection(ctx, actor, portable.Snapshot{}, "", &portable.Selection{})
			return e
		}},
	}
	for _, actor := range []store.Account{admin, user, blocked, child} {
		t.Run(actor.Login, func(t *testing.T) {
			preferences, err := svc.SessionPreferencesFor(actor.ID)
			if actor.ID == admin.ID || actor.ID == user.ID {
				if err != nil || preferences.ServerName == "" || !preferences.RetainKeys {
					t.Fatal("active account cannot read session preferences", err)
				}
			} else if !errors.Is(err, ErrAccess) {
				t.Fatal("blocked account read session preferences", err)
			}
			for _, op := range operations {
				if err := op.run(actor.ID); !errors.Is(err, ErrAccess) {
					t.Errorf("%s: expected access denial, got %v", op.name, err)
				}
			}
		})
	}
	// Missing identities cannot export or modify state either. Audit deliberately
	// preserves database lookup errors for its existing error handling contract.
	for _, op := range operations {
		if err := op.run("missing"); err == nil {
			t.Errorf("%s: unknown actor accepted", op.name)
		}
	}
	after, err := st.ImportFingerprint()
	if err != nil || after != before || svc.ApplicationStatus().State != "unknown" {
		t.Fatal("denied operation changed state", err)
	}

	root := model.BootstrapAccountID
	settings, err := svc.SettingsFor(root)
	if err != nil {
		t.Fatal(err)
	}
	settings.ServerName = "Updated by root"
	if _, err = svc.UpdateSettings(root, settings); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.AddressesFor(root); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.KeyPolicyFor(root); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.ApplicationStatusFor(root); err != nil {
		t.Fatal(err)
	}
	if _, _, err = svc.TransferInfo(root); err != nil {
		t.Fatal(err)
	}
	if _, _, err = svc.InspectImport(root); err != nil {
		t.Fatal(err)
	}
	data, err := svc.ExportArchive(root, false, "password", "export-fixture-password")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(data)
	snapshot, err := portable.Decrypt(data, "export-fixture-password")
	if err != nil || snapshot.State.Settings.ServerName != settings.ServerName {
		t.Fatal("authorized export failed", err)
	}
	for _, peer := range snapshot.State.Peers {
		if peer.PrivateKey != "" {
			t.Fatal("excluded client key was exported")
		}
	}
}

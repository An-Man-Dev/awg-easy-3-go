package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"awg-panel/internal/config"
	"awg-panel/internal/model"
	"awg-panel/internal/network"
	"awg-panel/internal/store"
)

func TestDeviceReadsFollowCurrentOwnership(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err = st.Initialize("export-fixture-password", false, model.Addresses{Revision: 1, VPNHost: "vpn.example.com"}); err != nil {
		t.Fatal(err)
	}
	create := func(login, role, manager string) store.Account {
		t.Helper()
		account, err := st.WriteAccount(model.BootstrapAccountID, store.Account{Login: login, Role: role, ManagerID: manager, Enabled: true, DeviceLimit: 10}, "export-fixture-password", false)
		if err != nil {
			t.Fatal(err)
		}
		return account
	}
	first := create("first", "admin", "")
	second := create("second", "admin", "")
	member := create("member", "user", first.ID)
	state, err := st.Load()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := model.NewPeer("Member device", "guest", 3, member.ID)
	if err != nil {
		t.Fatal(err)
	}
	state.Peers = append(state.Peers, peer)
	if err = st.Save(state); err != nil {
		t.Fatal(err)
	}
	svc, err := New(st, &network.Network{}, config.Config{Port: 51820})
	if err != nil {
		t.Fatal(err)
	}
	for _, actor := range []string{first.ID, member.ID, model.BootstrapAccountID} {
		result, err := svc.ExportFor(actor, peer.ID)
		if err != nil {
			t.Fatal(err)
		}
		if result.Filename != "vpn.example.com.conf" || result.ID != peer.ID || result.Name != peer.Name || result.KeyVersion != keyVersion(peer) || !result.StoredPrivateKey || !strings.Contains(result.Config, peer.PrivateKey) {
			t.Fatal("profile and device metadata disagree")
		}
	}
	for _, actor := range []string{second.ID, "missing-account"} {
		if _, err = svc.ExportFor(actor, peer.ID); !errors.Is(err, ErrAccess) {
			t.Fatal("foreign export allowed", err)
		}
	}
	if !svc.CanAccessDevice(first.ID, peer.ID) {
		t.Fatal("fixture owner cannot access device")
	}
	// Concurrent reads may see either ownership revision, but must be synchronized
	// with the account command. No host networking changes for this reassignment.
	readDone := make(chan error, 1)
	go func() {
		for range 20 {
			if _, err := svc.ListFor(first.ID); err != nil {
				readDone <- err
				return
			}
			if _, err := svc.ExportFor(first.ID, peer.ID); err != nil && !errors.Is(err, ErrAccess) {
				readDone <- err
				return
			}
		}
		readDone <- nil
	}()
	_, err = svc.ChangeAccount(context.Background(), model.BootstrapAccountID, member.ID, AccountChange{Login: member.Login, Role: member.Role, ManagerID: second.ID, Enabled: true, Revision: member.Revision}, false)
	if readErr := <-readDone; readErr != nil {
		t.Fatal(readErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.ExportFor(first.ID, peer.ID); !errors.Is(err, ErrAccess) {
		t.Fatal("stale preflight authorized export", err)
	}
	devices, err := svc.ListFor(first.ID)
	if err != nil || len(devices) != 0 {
		t.Fatal("former manager still sees device", err)
	}
	if _, err = svc.ExportFor(second.ID, peer.ID); err != nil {
		t.Fatal("new manager denied", err)
	}

	// Seed an inactive manager directly, without applying host networking.
	second.Enabled = false
	if _, err = st.WriteAccount(model.BootstrapAccountID, second, "", false); err != nil {
		t.Fatal(err)
	}
	for _, actor := range []string{second.ID, member.ID} {
		if _, err = svc.ExportFor(actor, peer.ID); !errors.Is(err, ErrAccess) {
			t.Fatal("inactive actor exported profile", err)
		}
		if _, err = svc.ListFor(actor); !errors.Is(err, ErrAccess) {
			t.Fatal("inactive actor listed devices", err)
		}
	}
}

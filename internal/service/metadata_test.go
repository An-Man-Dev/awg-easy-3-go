package service

import (
	"context"
	"testing"

	"awg-panel/internal/config"
	"awg-panel/internal/model"
	"awg-panel/internal/network"
	"awg-panel/internal/store"
)

func TestDeviceRenameAndNoopDoNotApplyNetwork(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err = st.Initialize("metadata-test-password", false, model.Addresses{Revision: 1, VPNHost: "vpn.example.com"}); err != nil {
		t.Fatal(err)
	}
	// No network commands are configured: accidentally applying would fail.
	svc, err := New(st, &network.Network{}, config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	before := svc.ApplicationStatus()
	id := svc.state.Peers[0].ID
	for range 2 {
		if err = svc.ChangeFor(context.Background(), model.BootstrapAccountID, id, "Renamed", "", nil, false); err != nil {
			t.Fatal(err)
		}
	}
	after, err := st.Load()
	if err != nil || after.Peers[0].Name != "Renamed" {
		t.Fatal("name not persisted", err)
	}
	if svc.ApplicationStatus() != before {
		t.Fatal("metadata changed network status")
	}
	events, err := st.Audit()
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, event := range events {
		if event.Action == "device.update" {
			count++
		}
	}
	if count != 1 {
		t.Fatal("rename must be audited once; noop must not write", count)
	}
	if _, err = svc.ExportFor(model.BootstrapAccountID, id); err != nil {
		t.Fatal(err)
	}
	events, err = st.Audit()
	if err != nil || events[0].Action != "device.export.prepared" || events[0].Target != id {
		t.Fatal("missing export audit", err)
	}
}

func TestBootstrapSkipsBlockedAndKeyless(t *testing.T) {
	state, err := model.NewState()
	if err != nil {
		t.Fatal(err)
	}
	state.Peers[0].AccountBlocked = true
	for _, slot := range []int{3, 4} {
		peer, err := model.NewPeer("Home", "home", slot, model.BootstrapAccountID)
		if err != nil {
			t.Fatal(err)
		}
		if slot == 3 {
			peer.PrivateKey = ""
		}
		state.Peers = append(state.Peers, peer)
	}
	settings := model.DefaultSettings(false)
	state.Settings = &settings
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := Service{store: st, state: state, network: &network.Network{}, config: config.Config{Host: "vpn.example.com", Port: 51820}}
	result, err := svc.BootstrapProfile()
	if err != nil || result.ID != state.Peers[2].ID || result.Config == "" || result.Link == "" {
		t.Fatal("wrong bootstrap profile", err)
	}

	entries, err := st.Audit()
	if err != nil || len(entries) != 1 || entries[0].Actor != "local-owner" || entries[0].Target != result.ID || entries[0].Action != "device.export.prepared" {
		t.Fatal("missing bootstrap audit", err)
	}
	st.Close()
	if failed, err := svc.BootstrapProfile(); err == nil || failed.Config != "" || failed.Link != "" {
		t.Fatal("unaudited bootstrap export")
	}
}

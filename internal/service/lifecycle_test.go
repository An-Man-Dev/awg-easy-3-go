package service

import (
	"net/netip"
	"testing"

	"awg-panel/internal/config"
	"awg-panel/internal/model"
	"awg-panel/internal/network"
	"awg-panel/internal/store"
)

func TestNewOwnsStateAndConfiguration(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	n := &network.Network{}
	if _, err = New(nil, n, config.Config{}); err == nil {
		t.Fatal("missing store accepted")
	}
	if _, err = New(st, nil, config.Config{}); err == nil {
		t.Fatal("missing network accepted")
	}
	if _, err = New(st, n, config.Config{}); err == nil {
		t.Fatal("uninitialized database accepted")
	}
	saved := model.Addresses{Revision: 1, VPNHost: "saved.example.com", PanelOrigin: "https://panel.example.com"}
	if err = st.Initialize("constructor-fixture-password", false, saved); err != nil {
		t.Fatal(err)
	}
	trusted := netip.MustParsePrefix("192.0.2.1/32")
	c := config.Config{Host: "old.example.com", Password: "bootstrap-only", TrustedProxies: []netip.Prefix{trusted}}
	s, err := New(st, n, c)
	if err != nil {
		t.Fatal(err)
	}
	c.TrustedProxies[0] = netip.MustParsePrefix("0.0.0.0/0")
	snapshot := s.Configuration()
	if snapshot.Password != "" || snapshot.Host != saved.VPNHost || snapshot.PublicOrigin != saved.PanelOrigin || snapshot.TrustedProxies[0] != trusted {
		t.Fatal("configuration is not independent or durable addresses were ignored")
	}
	snapshot.TrustedProxies[0] = c.TrustedProxies[0]
	if s.Configuration().TrustedProxies[0] != trusted {
		t.Fatal("returned configuration aliases service state")
	}
	state, err := st.Load()
	if err != nil {
		t.Fatal(err)
	}
	state.Settings.ServerName = "outside edit"
	settings, err := s.SettingsFor(model.BootstrapAccountID)
	if err != nil {
		t.Fatal(err)
	}
	if settings.ServerName == state.Settings.ServerName {
		t.Fatal("loaded state aliases service state")
	}
	if s.Failures() == nil {
		t.Fatal("missing failure notification channel")
	}
}

func TestStateSnapshotDoesNotShareMutableConfiguration(t *testing.T) {
	state, err := model.NewState()
	if err != nil {
		t.Fatal(err)
	}
	settings := model.DefaultSettings(false)
	state.Settings = &settings
	state.Addresses = &model.Addresses{VPNHost: "vpn.example.com"}
	state.KeyPolicy = &model.KeyPolicy{Retain: true}
	snapshot := state.Clone()
	snapshot.Profile["Jc"] = "999"
	snapshot.Peers[0].Name = "changed"
	snapshot.Settings.Client.DNS[0] = "192.0.2.1"
	snapshot.Addresses.VPNHost = "changed.example.com"
	snapshot.KeyPolicy.Retain = false
	if state.Profile["Jc"] == "999" || state.Peers[0].Name == "changed" || state.Settings.Client.DNS[0] == "192.0.2.1" || state.Addresses.VPNHost != "vpn.example.com" || !state.KeyPolicy.Retain {
		t.Fatal("snapshot can mutate live state")
	}
}

package network

import (
	"slices"
	"strings"
	"testing"

	"awg-panel/internal/config"
	"awg-panel/internal/model"
)

func TestPolicyIsolationAndFamilies(t *testing.T) {
	s, err := model.NewState()
	if err != nil {
		t.Fatal(err)
	}
	guest, err := model.NewPeer("Guest", "guest", 3, model.BootstrapAccountID)
	if err != nil {
		t.Fatal(err)
	}
	s.Peers = append(s.Peers, guest)
	n := &Network{Config: config.Config{PanelPort: 8881, ExternalBind: "0.0.0.0:9991"}, WAN4: "enp1s0", WAN6: "ens6", protected4: []string{"192.0.2.1"}}
	for _, v6 := range []bool{false, true} {
		n.IPv6 = v6
		policy := n.render(s)
		for _, expected := range []string{`iifname "awg0" drop`, `ip saddr @guest4 ip daddr @private4 drop`, `ip saddr @guest4 ip daddr @protected4 drop`, `ip saddr @guest4 tcp dport { 8881, 9991 } drop`, `iifname "awg0" oifname "awg0" drop`, `oifname "enp1s0" ip saddr 10.8.0.0/24 masquerade`} {
			if !strings.Contains(policy, expected) {
				t.Errorf("missing isolation rule: %s", expected)
			}
		}
		if strings.Index(policy, "ip saddr @guest4") > strings.Index(policy, "ct state established,related") {
			t.Fatal("established flows bypass guest checks")
		}
		if strings.Contains(policy, "ip6 saddr") != v6 || strings.Contains(policy, "type ipv6_addr") != v6 {
			t.Fatal("IPv6 policy differs from effective mode")
		}
		if strings.Contains(policy, "flush ruleset") || strings.Contains(policy, "eth0") {
			t.Fatal("policy owns unrelated rules or hardcodes WAN")
		}
	}
}

func TestBlockedAccountsAreAbsentFromPolicy(t *testing.T) {
	s, err := model.NewState()
	if err != nil {
		t.Fatal(err)
	}
	blocked, err := model.NewPeer("Blocked", "home", 3, "blocked-owner")
	if err != nil {
		t.Fatal(err)
	}
	blocked.AccountBlocked = true
	s.Peers = append(s.Peers, blocked)
	n := Network{IPv6: true, Config: config.Config{PanelPort: 8881}, WAN4: "wan", WAN6: "wan"}
	policy := n.render(s)
	if strings.Contains(policy, blocked.Address4()) || strings.Contains(policy, blocked.Address6()) {
		t.Fatal("blocked account present in firewall")
	}
	if !strings.Contains(policy, `ip saddr @home4 ip daddr @home4 accept`) {
		t.Fatal("shared home network lost")
	}
	runtime := s.Runtime()
	if runtime.Peers[1].Enabled || !s.Peers[1].Enabled {
		t.Fatal("suspension changed desired device switch")
	}
}

func TestPolicyRenderingDoesNotMutateProtectedAddresses(t *testing.T) {
	state, err := model.NewState()
	if err != nil {
		t.Fatal(err)
	}
	addresses := []string{"192.0.2.9", "192.0.2.1", "192.0.2.9"}
	n := Network{Config: config.Config{PanelPort: 8881}, WAN4: "wan", protected4: slices.Clone(addresses)}
	first := n.render(state)
	if !slices.Equal(n.protected4, addresses) {
		t.Fatal("rendering mutated prepared addresses")
	}
	if n.render(state) != first {
		t.Fatal("policy rendering is not repeatable")
	}
	if !strings.Contains(first, "elements = { 192.0.2.1, 192.0.2.9 }") {
		t.Fatal("protected addresses are not sorted and deduplicated")
	}
}

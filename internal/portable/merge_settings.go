package portable

import (
	"fmt"
	"maps"
	"reflect"
)

func (m *mergeState) mergeSettings() error {
	current, incoming := m.current, m.incoming
	selection := m.selection
	out, plan := &m.out, &m.plan
	settings, addresses, policy := out.State.Settings, out.State.Addresses, out.State.KeyPolicy
	seen := map[string]bool{}
	for _, key := range selection.Settings {
		if seen[key] {
			return invalidArchive("Duplicate setting selection")
		}
		seen[key] = true
		switch key {
		case "serverName":
			settings.ServerName = incoming.State.Settings.ServerName
		case "dns":
			settings.Client.DNS = incoming.State.Settings.Client.Clone().DNS
		case "mtu":
			settings.Client.MTU = incoming.State.Settings.Client.MTU
		case "keepalive":
			settings.Client.PersistentKeepalive = incoming.State.Settings.Client.PersistentKeepalive
		case "routes":
			settings.Client.AllowedIPs = incoming.State.Settings.Client.Clone().AllowedIPs
		case "vpnHost":
			addresses.VPNHost = incoming.State.Addresses.VPNHost
		case "panelOrigin":
			addresses.PanelOrigin = incoming.State.Addresses.PanelOrigin
		case "keyPolicy":
			policy.Retain = incoming.State.KeyPolicy.Retain
		case "serverKeys":
			out.State.PrivateKey = incoming.State.PrivateKey
			out.State.PublicKey = incoming.State.PublicKey
		case "awgProfile":
			out.State.Profile = maps.Clone(incoming.State.Profile)
		default:
			return invalidArchive("Unknown server setting")
		}
		detail := key
		switch key {
		case "serverName":
			detail = fmt.Sprintf("Server name: %s → %s", current.State.Settings.ServerName, settings.ServerName)
		case "dns":
			detail = fmt.Sprintf("DNS: %v → %v", current.State.Settings.Client.DNS, settings.Client.DNS)
		case "mtu":
			detail = fmt.Sprintf("MTU: %d → %d", current.State.Settings.Client.MTU, settings.Client.MTU)
		case "keepalive":
			detail = fmt.Sprintf("Keepalive: %d → %d", current.State.Settings.Client.PersistentKeepalive, settings.Client.PersistentKeepalive)
		case "routes":
			detail = fmt.Sprintf("Routes: %v → %v", current.State.Settings.Client.AllowedIPs, settings.Client.AllowedIPs)
		case "vpnHost":
			detail = fmt.Sprintf("VPN endpoint: %s → %s", current.State.Addresses.VPNHost, addresses.VPNHost)
		case "panelOrigin":
			detail = fmt.Sprintf("Panel address: %s → %s", current.State.Addresses.PanelOrigin, addresses.PanelOrigin)
		case "keyPolicy":
			detail = fmt.Sprintf("Retain client keys: %t → %t (existing saved keys kept)", current.State.KeyPolicy.Retain, policy.Retain)
		}
		plan.Changes = append(plan.Changes, "Import setting: "+detail)
	}
	if !reflect.DeepEqual(*settings, *current.State.Settings) {
		settings.Revision++
	}
	if !reflect.DeepEqual(*addresses, *current.State.Addresses) {
		addresses.Revision++
	}
	if !reflect.DeepEqual(*policy, *current.State.KeyPolicy) {
		policy.Revision++
	}
	m.selectedSettings = seen
	return nil
}

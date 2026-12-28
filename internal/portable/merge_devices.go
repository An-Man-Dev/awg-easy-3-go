package portable

import (
	"awg-panel/internal/model"
	"fmt"
)

func (m *mergeState) mergeDevices() error {
	current, incoming := m.current, m.incoming
	selection := m.selection
	out, plan := &m.out, &m.plan
	indices, mapping := m.accountIndices, m.accountMapping
	sourceDevices := map[string]model.Peer{}
	deviceIndices := map[string]int{}
	for _, p := range incoming.State.Peers {
		sourceDevices[p.ID] = p
	}
	for i, p := range out.State.Peers {
		deviceIndices[p.ID] = i
	}
	selected := map[string]bool{}
	targets := map[string]bool{}
	for _, choice := range selection.Devices {
		p, ok := sourceDevices[choice.ID]
		if !ok || selected[choice.ID] {
			return invalidArchive("Unknown or duplicate device selection")
		}
		selected[choice.ID] = true
		target := choice.TargetID
		if target == "" {
			target = p.ID
		}
		index, exists := deviceIndices[target]
		if targets[target] {
			return invalidArchive("Multiple devices cannot replace one target")
		}
		targets[target] = true
		if choice.Action == "add" {
			if exists || target != p.ID {
				return invalidArchive("Device ID exists; choose replace or skip")
			}
		} else if choice.Action == "replace" {
			if !exists {
				return invalidArchive("Device replacement target does not exist")
			}
		} else {
			return invalidArchive("Choose add or replace for each selected device")
		}
		p.ID = target
		if owner, ok := mapping[p.OwnerID]; ok {
			p.OwnerID = owner
		}
		if _, ok := indices[p.OwnerID]; !ok {
			return invalidArchive("%s", "Select or map the owner of device "+p.Name)
		}
		if choice.Slot != 0 {
			p.Slot = choice.Slot
		}
		for _, old := range current.State.Peers {
			if old.ID != p.ID && (old.Slot == p.Slot || old.PublicKey == p.PublicKey) {
				return invalidArchive("VPN address/public key already belongs to another device; choose its replacement target or a free address")
			}
		}
		if !selection.ClientKeys {
			p.PrivateKey = ""
		}
		if exists && p.PrivateKey == "" {
			old := out.State.Peers[index]
			if p.PublicKey == old.PublicKey {
				p.PrivateKey = old.PrivateKey
			} else if old.PrivateKey != "" && !selection.DropIncompatibleKeys {
				return invalidArchive("%s", "Device "+p.Name+" changes its public key; include the matching private key or explicitly allow discarding the incompatible stored key")
			}
		}
		if exists {
			out.State.Peers[index] = p
		} else {
			deviceIndices[p.ID] = len(out.State.Peers)
			out.State.Peers = append(out.State.Peers, p)
		}
		plan.Changes = append(plan.Changes, fmt.Sprintf("%s device: %s → 10.8.0.%d (owner %s)", choice.Action, p.Name, p.Slot, p.OwnerID))
	}
	slots := map[int]bool{}
	keys := map[string]bool{}
	for _, p := range out.State.Peers {
		if slots[p.Slot] || keys[p.PublicKey] {
			return invalidArchive("%s", "VPN address or public key conflict: "+p.Name+"; choose another address/target or skip this device")
		}
		slots[p.Slot] = true
		keys[p.PublicKey] = true
	}
	return nil
}

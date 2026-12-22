package portable

import (
	"awg-panel/internal/model"
	"reflect"
)

func (m *mergeState) validateResult() error {
	current, incoming := m.current, m.incoming
	selection := m.selection
	out, plan := &m.out, &m.plan
	seen := m.selectedSettings
	if len(selection.Devices) > 0 || seen["serverKeys"] || seen["awgProfile"] {
		if incoming.Requirements != current.Requirements {
			return invalidArchive("Device/server identity import requires matching protocol, ports, subnets and IPv6 mode")
		}
	}
	if len(selection.Devices) > 0 && (out.State.PublicKey != incoming.State.PublicKey || !reflect.DeepEqual(out.State.Profile, incoming.State.Profile)) {
		plan.Warnings = append(plan.Warnings, "Imported devices use a different server identity or AWG profile; existing source client profiles will need updating")
	}
	if out.State.PublicKey != current.State.PublicKey || !reflect.DeepEqual(out.State.Profile, current.State.Profile) {
		plan.Warnings = append(plan.Warnings, "Server keys or AWG profile change affects ALL existing devices; client profiles may need updating")
	}
	if len(selection.Devices) > 0 || len(selection.Settings) > 0 || len(selection.Accounts) > 0 {
		plan.Warnings = append(plan.Warnings, "VPN connections may be interrupted; all web sessions will be signed out")
	}
	if len(plan.Changes) == 0 {
		return invalidArchive("Select at least one setting, account or device")
	}
	limits := map[string]int{}
	for _, a := range out.Accounts {
		if a.Role != "superadmin" {
			limits[a.ID] = a.DeviceLimit
		}
	}
	if model.CheckDeviceQuotaGrowth(current.State.Peers, out.State.Peers, limits) != nil {
		return invalidArchive("Device quota exceeded; import the owner's quota with the account, raise it first, or select fewer devices")
	}
	out.State = out.RuntimeState()

	if err := out.Validate(); err != nil {
		return invalidArchive("Selected combination is invalid; check account hierarchy, home access and device parameters")
	}
	return nil
}

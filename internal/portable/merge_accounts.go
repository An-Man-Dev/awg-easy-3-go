package portable

import (
	"fmt"
)

func (m *mergeState) mergeAccounts() error {
	current, incoming := m.current, m.incoming
	selection := m.selection
	out, plan := &m.out, &m.plan
	sourceAccounts := map[string]Account{}
	indices := map[string]int{}
	mapping := map[string]string{}
	for _, a := range incoming.Accounts {
		sourceAccounts[a.ID] = a
	}
	for i, a := range out.Accounts {
		indices[a.ID] = i
	}
	selected := map[string]bool{}
	targets := map[string]bool{}
	for _, choice := range selection.Accounts {
		a, ok := sourceAccounts[choice.ID]
		if !ok || selected[choice.ID] {
			return invalidArchive("Unknown or duplicate account selection")
		}
		selected[choice.ID] = true
		target := choice.TargetID
		if target == "" {
			target = a.ID
		}
		index, exists := indices[target]
		switch choice.Action {
		case "map":
			if !exists || out.Accounts[index].Role != a.Role {
				return invalidArchive("Account mapping requires an existing account with the same role")
			}
			if choice.Password || choice.TOTP || choice.Login != "" {
				return invalidArchive("Mapped accounts cannot import credentials or login")
			}
			mapping[a.ID] = target
			plan.Changes = append(plan.Changes, "Map account "+a.Login+" to "+out.Accounts[index].Login)
			continue
		case "add":
			if exists || target != a.ID || a.Role == "superadmin" {
				return invalidArchive("New account ID already exists; choose replace or map")
			}
			if !choice.Password {
				return invalidArchive("New accounts require importing their password")
			}
		case "replace":
			if choice.TOTP && target != a.ID && a.MFA != nil && len(a.MFA.RecoveryHashes) > 0 {
				return invalidArchive("Recovery codes are bound to the source account ID. Clear the TOTP selection or import the account with its original ID.")
			}
			if !exists || out.Accounts[index].Role != a.Role {
				return invalidArchive("Replace requires an existing account with the same role")
			}
		default:
			return invalidArchive("Choose add, replace or map for each selected account")
		}
		if targets[target] {
			return invalidArchive("Multiple accounts cannot replace the same target")
		}
		targets[target] = true
		mapping[a.ID] = target
	}
	for _, choice := range selection.Accounts {
		if choice.Action == "map" {
			continue
		}
		a := sourceAccounts[choice.ID]
		a.ID = mapping[a.ID]
		if choice.Login != "" {
			a.Login = choice.Login
		}
		for _, old := range current.Accounts {
			if old.ID != a.ID && old.Login == a.Login {
				return invalidArchive("%s", "Login already belongs to another account; rename, map or skip: "+a.Login)
			}
		}
		if a.ManagerID != "" {
			if mapped, ok := mapping[a.ManagerID]; ok {
				a.ManagerID = mapped
			}
		}
		if index, exists := indices[a.ID]; exists {
			old := out.Accounts[index]
			if !choice.Password {
				a.PasswordHash = old.PasswordHash
			}
			if !choice.TOTP {
				a.MFA = old.MFA
			}
			out.Accounts[index] = a
		} else {
			if !choice.TOTP {
				a.MFA = nil
			}
			indices[a.ID] = len(out.Accounts)
			out.Accounts = append(out.Accounts, a)
		}
		plan.Changes = append(plan.Changes, fmt.Sprintf("%s account: %s (device limit: %s)", choice.Action, a.Login, quotaLabel(a)))
		if choice.Password {
			plan.Warnings = append(plan.Warnings, "Import password for "+a.Login)
		}
		if choice.TOTP {
			plan.Warnings = append(plan.Warnings, "Replace TOTP and recovery codes for "+a.Login+" (including disabling TOTP if absent)")
		}
	}
	logins := map[string]bool{}
	for _, a := range out.Accounts {
		if logins[a.Login] {
			return invalidArchive("%s", "Login conflict: "+a.Login+"; rename, map or skip the incoming account")
		}
		logins[a.Login] = true
		if a.Role == "user" {
			index, ok := indices[a.ManagerID]
			if !ok || out.Accounts[index].Role != "admin" {
				return invalidArchive("%s", "Select or map the managing administrator for "+a.Login)
			}
		}
	}
	m.accountIndices, m.accountMapping = indices, mapping
	return nil
}

func quotaLabel(a Account) string {
	if a.Role == "superadmin" {
		return "unlimited"
	}
	return fmt.Sprint(a.DeviceLimit)
}

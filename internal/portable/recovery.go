package portable

import (
	"slices"

	"awg-panel/internal/auth"
)

// RestoredFactor is shared by the preview and the final SQLite transaction.
// The incoming secret has already passed canonical Base32 validation.
func RestoredFactor(old *MFA, next MFA) MFA {
	if old == nil {
		return next
	}
	secret, err := auth.CanonicalTOTPSecret(old.Secret)
	if err == nil && secret == next.Secret {
		next.LastStep = max(old.LastStep, next.LastStep)
		next.RecoveryHashes = slices.DeleteFunc(slices.Clone(next.RecoveryHashes), func(hash string) bool {
			return !slices.Contains(old.RecoveryHashes, hash)
		})
	}
	return next
}

func (s Snapshot) RecoveryWarnings(current Snapshot) []string {
	existing := make(map[string]*MFA, len(current.Accounts))
	for _, a := range current.Accounts {
		existing[a.ID] = a.MFA
	}
	var warnings []string
	for _, a := range s.Accounts {
		if a.MFA == nil {
			continue
		}
		factor := RestoredFactor(existing[a.ID], *a.MFA)
		if len(factor.RecoveryHashes) == 0 {
			warnings = append(warnings, "No recovery codes will remain for "+a.Login+". Generate new codes after import.")
		}
	}
	return warnings
}

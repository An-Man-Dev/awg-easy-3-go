package service

import (
	"context"
	"database/sql"
	"errors"

	"awg-panel/internal/model"
	"awg-panel/internal/store"
)

// AccountView is safe for API serialization. Credential hashes belong to the
// store record and cannot accidentally become part of this response.
type AccountView struct {
	DeviceCount int    `json:"deviceCount"`
	DeviceLimit int    `json:"deviceLimit"`
	Note        string `json:"note,omitempty"`
	ID          string `json:"id"`
	Login       string `json:"login"`
	Role        string `json:"role"`
	Enabled     bool   `json:"enabled"`
	Active      bool   `json:"active"`
	ManagerID   string `json:"managerId"`
	Revision    int64  `json:"revision"`
	CreatedAt   string `json:"createdAt"`
	TOTPEnabled bool   `json:"totpEnabled"`
}

func accountView(a store.Account) AccountView {
	return AccountView{DeviceCount: a.DeviceCount, DeviceLimit: a.DeviceLimit, Note: a.Note,
		ID: a.ID, Login: a.Login, Role: a.Role, Enabled: a.Enabled, Active: a.Active,
		ManagerID: a.ManagerID, Revision: a.Revision, CreatedAt: a.CreatedAt, TOTPEnabled: a.TOTPEnabled}
}

// AccountChange describes editable fields, not a row to be persisted. A nil
// quota preserves the existing limit, or uses the default on creation.
type AccountChange struct {
	DeviceLimit *int   `json:"deviceLimit"`
	Note        string `json:"note"`
	Login       string `json:"login"`
	Role        string `json:"role"`
	ManagerID   string `json:"managerId"`
	Enabled     bool   `json:"enabled"`
	Revision    int64  `json:"revision"`
	Password    string `json:"password"`
}

// AccountChangeResult includes every account whose web access must be revoked.
// HTTP holds its exclusive configuration lock until it applies that revocation.
// Other callers must provide the same synchronization with session admission.
type AccountChangeResult struct {
	Account        AccountView
	RevokeAccounts []string
	RevokeAll      bool
}

func (s *Service) ChangeAccount(ctx context.Context, actor, id string, input AccountChange, remove bool) (AccountChangeResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return AccountChangeResult{RevokeAll: true}, unavailable("service is stopping")
	}
	limit := model.DefaultDeviceLimit
	var previous store.Account
	if id != "" {
		var err error
		previous, err = s.store.Account(id)
		if errors.Is(err, sql.ErrNoRows) {
			return AccountChangeResult{}, ErrAccess
		}
		if err != nil {
			return AccountChangeResult{}, err
		}
		limit = previous.DeviceLimit
	}
	if input.DeviceLimit != nil {
		limit = *input.DeviceLimit
	}
	next := store.Account{ID: id, DeviceLimit: limit, Note: input.Note, Login: input.Login,
		Role: input.Role, ManagerID: input.ManagerID, Enabled: input.Enabled, Revision: input.Revision}
	if remove {
		next = previous
		next.Revision = input.Revision
	}
	saved, err := s.writeAccountLocked(ctx, actor, next, input.Password, remove)
	if err != nil {
		return AccountChangeResult{RevokeAll: s.failed}, err
	}
	result := AccountChangeResult{Account: accountView(saved), RevokeAccounts: []string{saved.ID}}
	all, err := s.store.Accounts()
	if err != nil {
		// The write already succeeded. Fail closed even if its affected hierarchy
		// cannot be read; transport must revoke access before returning the error.
		result.RevokeAll = true
		return result, unavailable("account saved; sign in again")
	}
	for _, account := range all {
		if account.ManagerID == saved.ID {
			result.RevokeAccounts = append(result.RevokeAccounts, account.ID)
		}
	}
	return result, nil
}

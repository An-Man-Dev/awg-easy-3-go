package service

import (
	"awg-panel/internal/model"
	"awg-panel/internal/store"
	"context"
	"errors"
	"time"
)

var ErrAccess = errors.New("object not found or access denied")

// HTTP serializes account mutations against all authenticated requests. These
// service checks also guard mutations under mu, alongside device state changes.
func (s *Service) canManageOwner(actor, owner string) bool {
	a, err := s.store.Account(actor)
	if err != nil {
		return false
	}
	o, err := s.store.Account(owner)
	return err == nil && a.CanManage(o)
}
func (s *Service) canAccessDevice(actor, id string) bool {
	for _, p := range s.state.Peers {
		if p.ID == id {
			return s.canManageOwner(actor, p.OwnerID)
		}
	}
	return false
}
func (s *Service) CanAccessDevice(actor, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.canAccessDevice(actor, id)
}
func (s *Service) AccountsFor(actor string) ([]AccountView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accountsForLocked(actor)
}

func (s *Service) accountsForLocked(actor string) ([]AccountView, error) {
	a, err := s.store.Account(actor)
	if err != nil || !a.Active {
		return nil, ErrAccess
	}
	all, err := s.store.Accounts()
	if err != nil {
		return nil, err
	}
	out := []AccountView{}
	for _, o := range all {
		if a.CanManage(o) {
			if !a.CanManageNote(o) {
				o.Note = ""
			}
			out = append(out, accountView(o))
		}
	}
	return out, nil
}
func (s *Service) ListFor(actor string) ([]View, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	accounts, err := s.accountsForLocked(actor)
	if err != nil {
		return nil, err
	}
	owners := map[string]bool{}
	for _, a := range accounts {
		owners[a.ID] = true
	}
	out := []View{}
	for _, v := range s.listLocked() {
		if owners[v.OwnerID] {
			out = append(out, v)
		}
	}
	return out, nil
}
func reachableHome(state model.State) error {
	for _, p := range state.Peers {
		if p.Enabled && !p.AccountBlocked && p.Group == "home" {
			return nil
		}
	}
	return invalidMessage("keep at least one home device enabled under an active account")
}

// Account roles cannot be changed through this operation. Only the bootstrap
// superadministrator can change its own login, using the dedicated password flow.
// Caller holds s.mu for preparation, the write and affected-account discovery.
func (s *Service) writeAccountLocked(ctx context.Context, actor string, next store.Account, password string, remove bool) (store.Account, error) {
	if s.failed {
		return store.Account{}, unavailable("service is stopping")
	}
	if next.DeviceLimit < 0 || next.DeviceLimit > model.MaxDeviceLimit {
		return store.Account{}, invalidMessage("device limit must be between 0 and 253")
	}
	if len(next.Note) > 2000 {
		return store.Account{}, invalidMessage("note must not exceed 2000 bytes")
	}
	if !store.ValidLogin(next.Login) {
		return store.Account{}, invalidMessage("login must use 1-64 lowercase letters, digits, dots, underscores or hyphens")
	}
	if next.Role != "admin" && next.Role != "user" && next.Role != "superadmin" {
		return store.Account{}, invalidMessage("invalid role")
	}
	if (next.ID == "" || password != "") && (len(password) < 12 || len(password) > 256) {
		return store.Account{}, invalidMessage("password must contain 12 to 256 bytes")
	}
	a, err := s.store.Account(actor)
	if err != nil || !a.Active || a.Role == "user" {
		return store.Account{}, ErrAccess
	}
	if next.ID == "" {
		if a.Role != "superadmin" && next.DeviceLimit != model.DefaultDeviceLimit {
			return store.Account{}, ErrAccess
		}
		if remove || next.Role == "superadmin" || (next.Role == "admin" && a.Role != "superadmin") {
			return store.Account{}, ErrAccess
		}
	} else {
		old, e := s.store.Account(next.ID)
		if e != nil || !a.CanManage(old) {
			return store.Account{}, ErrAccess
		}
		if (a.Role != "superadmin" || old.Role == "superadmin") && next.DeviceLimit != old.DeviceLimit {
			return store.Account{}, ErrAccess
		}
		if !a.CanManageNote(old) {
			if next.Note != "" {
				return store.Account{}, ErrAccess
			}
			next.Note = old.Note
		}
		if old.Role != next.Role {
			return store.Account{}, invalidMessage("account role cannot be changed")
		}
		if old.Revision != next.Revision {
			return store.Account{}, store.ErrSettingsConflict
		}
		if old.ID == a.ID && (remove || !next.Enabled || password != "") {
			return store.Account{}, invalidMessage("use your own password form; self-blocking and self-deletion are not allowed")
		}
		if old.Role == "superadmin" && (remove || !next.Enabled || password != "") {
			return store.Account{}, invalidMessage("superadministrator cannot be disabled, deleted or reset here")
		}
	}
	if next.Role == "user" {
		if a.Role == "admin" {
			if next.ManagerID != "" && next.ManagerID != a.ID {
				return store.Account{}, ErrAccess
			}
			next.ManagerID = a.ID
		}
		manager, e := s.store.Account(next.ManagerID)
		if e != nil || manager.Role != "admin" {
			return store.Account{}, invalidMessage("select an administrator for this user")
		}
	} else if next.ManagerID != "" {
		return store.Account{}, invalidMessage("only users have a managing administrator")
	}
	// Preserve an independent route into the panel before committing a suspension.
	all, err := s.store.Accounts()
	if err != nil {
		return store.Account{}, err
	}
	enabled := map[string]bool{}
	managers := map[string]string{}
	for _, v := range all {
		enabled[v.ID] = v.Enabled
		managers[v.ID] = v.ManagerID
	}
	if next.ID != "" {
		enabled[next.ID] = next.Enabled && !remove
		managers[next.ID] = next.ManagerID
	}
	preview := s.state
	preview.Peers = append([]model.Peer{}, s.state.Peers...)
	for i, p := range preview.Peers {
		m := managers[p.OwnerID]
		preview.Peers[i].AccountBlocked = !enabled[p.OwnerID] || (m != "" && !enabled[m])
	}
	if err = reachableHome(preview); err != nil {
		return store.Account{}, err
	}
	result, err := s.store.WriteAccount(actor, next, password, remove)
	if err != nil {
		if errors.Is(err, store.ErrSettingsConflict) || errors.Is(err, store.ErrAccountInUse) || errors.Is(err, store.ErrLoginInUse) || errors.Is(err, store.ErrArchiveCapacity) {
			return store.Account{}, err
		}
		s.fail(err)
		return store.Account{}, unavailable("account could not be committed; service is restarting")
	}
	// Reload derived account blocking, never overwrite user device switches.
	state, err := s.store.Load()
	if err != nil {
		s.fail(err)
		return store.Account{}, unavailable("account saved but state reload failed; service is restarting")
	}
	changed := false
	previous := map[string]bool{}
	for _, p := range s.state.Peers {
		previous[p.ID] = p.AccountBlocked
	}
	for _, p := range state.Peers {
		if p.AccountBlocked != previous[p.ID] {
			changed = true
			break
		}
	}
	s.state = state
	if changed {
		s.ApplicationStarted()
		s.observationOK = false
		apply, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if err = s.network.Apply(apply, state); err != nil {
			s.fail(err)
			return store.Account{}, unavailable("account saved but VPN update failed; service is restarting")
		}
		s.ApplicationApplied()
	}
	if !remove {
		saved, e := s.store.Account(result.ID)
		if e != nil {
			s.fail(e)
			return store.Account{}, unavailable("account saved but could not be read; service is restarting")
		}
		if !a.CanManageNote(saved) {
			saved.Note = ""
		}
		return saved, e
	}
	return result, nil
}

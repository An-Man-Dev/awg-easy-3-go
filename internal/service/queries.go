package service

import "awg-panel/internal/store"

// AuditFor keeps the global-audit permission in the application layer, including
// for callers other than HTTP. Entries contain field names, never secret values.
func (s *Service) AuditFor(actor string) ([]store.AuditEntry, error) {
	return s.AuditPageFor(actor, 0)
}
func (s *Service) AuditPageFor(actor string, before int64) ([]store.AuditEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	account, err := s.store.Account(actor)
	if err != nil {
		return nil, err
	}
	if !account.Active || account.Role != "superadmin" {
		return nil, ErrAccess
	}
	return s.store.AuditBefore(before)
}

func (s *Service) IPv6Enabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.network.IPv6
}

// SessionPreferences is the small, non-secret subset of global configuration
// available to every signed-in role. Full settings remain superadmin-only.
type SessionPreferences struct {
	ServerName string
	RetainKeys bool
}

func (s *Service) SessionPreferencesFor(actor string) (SessionPreferences, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	account, err := s.store.Account(actor)
	if err != nil || !account.Active {
		return SessionPreferences{}, ErrAccess
	}
	retain := true
	if s.state.KeyPolicy != nil {
		retain = s.state.KeyPolicy.Retain
	}
	return SessionPreferences{ServerName: s.settingsLocked().ServerName, RetainKeys: retain}, nil
}

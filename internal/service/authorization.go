package service

import "awg-panel/internal/model"

// Caller holds mu across the permission check and the complete operation.
// This is an actor/scope check, not authentication: transports must authenticate
// actor IDs and enforce their own fresh-proof and session-admission contracts.
func (s *Service) requireSuperadminLocked(actor string) error {
	account, err := s.store.Account(actor)
	if err != nil || !account.Active || account.Role != "superadmin" {
		return ErrAccess
	}
	return nil
}

// Administrative reads use the same permission boundary as writes.
func (s *Service) SettingsFor(actor string) (model.Settings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSuperadminLocked(actor); err != nil {
		return model.Settings{}, err
	}
	return s.settingsLocked(), nil
}
func (s *Service) AddressesFor(actor string) (model.Addresses, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSuperadminLocked(actor); err != nil {
		return model.Addresses{}, err
	}
	return *s.state.Addresses, nil
}
func (s *Service) KeyPolicyFor(actor string) (KeyPolicyView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSuperadminLocked(actor); err != nil {
		return KeyPolicyView{}, err
	}
	return s.keyPolicy(), nil
}
func (s *Service) ApplicationStatusFor(actor string) (ApplicationStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSuperadminLocked(actor); err != nil {
		return ApplicationStatus{}, err
	}
	return s.ApplicationStatus(), nil
}

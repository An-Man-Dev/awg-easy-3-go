package service

import (
	"awg-panel/internal/config"
	"awg-panel/internal/model"
	"awg-panel/internal/store"
	"context"
	"time"
)

func (s *Service) UpdateAddresses(ctx context.Context, actor string, next model.Addresses) (model.Addresses, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSuperadminLocked(actor); err != nil {
		return model.Addresses{}, err
	}
	if s.failed {
		return model.Addresses{}, unavailable("service is stopping")
	}
	if err := next.Validate(); err != nil {
		return model.Addresses{}, invalid(err)
	}
	if next.Revision != s.state.Addresses.Revision {
		return model.Addresses{}, store.ErrSettingsConflict
	}
	next.PanelOrigin, _ = config.PublicOrigin(next.PanelOrigin)
	proposed := s.config
	proposed.Host = next.VPNHost
	proposed.PublicOrigin = next.PanelOrigin
	apply, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	prepared, err := s.network.PrepareAddresses(apply, proposed)
	if err != nil {
		return model.Addresses{}, invalidMessage("addresses could not be resolved; no changes saved")
	}
	s.ApplicationStarted()
	expected := next.Revision
	next.Revision++
	if err = s.store.SaveAddresses(next, expected); err != nil {
		s.fail(err)
		return model.Addresses{}, unavailable("addresses could not be committed; service is stopping")
	}
	s.state.Addresses = &next
	s.config = proposed
	s.observationOK = false
	if err = s.network.ApplyAddresses(apply, s.state, prepared); err != nil {
		s.fail(err)
		return model.Addresses{}, unavailable("addresses saved but network apply failed; service is restarting")
	}
	s.ApplicationApplied()
	return next, nil
}

package service

import (
	"fmt"
	"slices"

	"awg-panel/internal/config"
	"awg-panel/internal/network"
	"awg-panel/internal/store"
)

// New loads durable state without applying host networking. The caller owns the
// store lifetime and must close it after all service work has stopped. Network
// ownership transfers to the service; callers must not mutate it concurrently.
func New(st *store.Store, n *network.Network, c config.Config) (*Service, error) {
	if st == nil || n == nil {
		return nil, fmt.Errorf("service requires a store and network")
	}
	state, err := st.Load()
	if err != nil {
		return nil, err
	}
	c.Password = ""
	c.TrustedProxies = slices.Clone(c.TrustedProxies)
	c.Host, c.PublicOrigin = state.Addresses.VPNHost, state.Addresses.PanelOrigin
	return &Service{store: st, network: n, state: state, config: c, fatal: make(chan error, 1)}, nil
}

// Configuration returns an independent snapshot for transport setup. Runtime
// address changes must use UpdateAddresses or import, not edit this copy.
func (s *Service) Configuration() config.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.config
	c.TrustedProxies = slices.Clone(c.TrustedProxies)
	return c
}

// Failures reports an unrecoverable persistence or network-application failure.
// The owner must stop the process so startup can recover from durable state.
func (s *Service) Failures() <-chan error { return s.fatal }

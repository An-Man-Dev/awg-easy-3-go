package model

import (
	"maps"
	"slices"
)

// Clone detaches every mutable field so snapshots can cross ownership boundaries.
func (s State) Clone() State {
	s.Profile = maps.Clone(s.Profile)
	s.Peers = slices.Clone(s.Peers)
	if s.Addresses != nil {
		value := *s.Addresses
		s.Addresses = &value
	}
	if s.KeyPolicy != nil {
		value := *s.KeyPolicy
		s.KeyPolicy = &value
	}
	if s.Settings != nil {
		value := *s.Settings
		value.Client = value.Client.Clone()
		s.Settings = &value
	}
	return s
}

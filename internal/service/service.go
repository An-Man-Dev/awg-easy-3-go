package service

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"awg-panel/internal/config"
	"awg-panel/internal/model"
	"awg-panel/internal/network"
	"awg-panel/internal/store"
)

// Service owns runtime configuration and serializes changes to durable and
// network state. Construct it with New; it must not be copied after first use.
type Service struct {
	mu             sync.Mutex
	applicationMu  sync.Mutex
	application    ApplicationStatus
	state          model.State
	store          *store.Store
	network        *network.Network
	config         config.Config
	fatal          chan error
	failed         bool
	observations   map[string]time.Time
	liveHandshakes map[string]time.Time
	observedAt     time.Time
	observationOK  bool
}
type View struct {
	OwnerID          string    `json:"ownerId"`
	AccountBlocked   bool      `json:"accountBlocked"`
	StoredPrivateKey bool      `json:"storedPrivateKey"`
	KeyVersion       string    `json:"keyVersion"`
	Activity         Activity  `json:"activity"`
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Group            string    `json:"group"`
	Enabled          bool      `json:"enabled"`
	Address4         string    `json:"address4"`
	Address6         string    `json:"address6,omitempty"`
	CreatedAt        time.Time `json:"createdAt"`
}

func (s *Service) List() []View {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listLocked()
}

// Caller holds mu so ownership and device observations belong to one read.
func (s *Service) listLocked() []View {
	out := make([]View, 0, len(s.state.Peers))
	for _, p := range s.state.Peers {
		v := View{OwnerID: p.OwnerID, AccountBlocked: p.AccountBlocked, ID: p.ID, Name: p.Name, Group: p.Group, Enabled: p.Enabled, Address4: p.Address4(), CreatedAt: p.CreatedAt, StoredPrivateKey: p.PrivateKey != "", KeyVersion: keyVersion(p), Activity: s.activity(p.ID, p.Enabled && !p.AccountBlocked, time.Now())}
		if s.network.IPv6 {
			v.Address6 = p.Address6()
		}
		out = append(out, v)
	}
	return out
}
func (s *Service) Home(ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.state.Peers {
		if p.Enabled && !p.AccountBlocked && p.Group == "home" && (ip.String() == p.Address4() || (s.network.IPv6 && ip.String() == p.Address6())) {
			return true
		}
	}
	return false
}
func (s *Service) fail(err error) {
	s.failed = true
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_ = s.network.Down(ctx)
	s.ApplicationFailed()
	select {
	case s.fatal <- err:
	default:
	}
}
func (s *Service) Change(ctx context.Context, id, name, group string, enabled *bool, remove bool) error {
	return s.ChangeFor(ctx, model.BootstrapAccountID, id, name, group, enabled, remove)
}
func (s *Service) ChangeFor(ctx context.Context, actor, id, name, group string, enabled *bool, remove bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return unavailable("network is unavailable")
	}
	if !s.canAccessDevice(actor, id) {
		return ErrAccess
	}
	next := s.state
	next.Peers = append([]model.Peer{}, s.state.Peers...)
	if id == "" {
		return invalidMessage("use device issuance to create a device")
	} else {
		found := false
		for i, p := range next.Peers {
			if p.ID != id {
				continue
			}
			found = true
			if remove {
				next.Peers = append(next.Peers[:i], next.Peers[i+1:]...)
			} else {
				if name != "" {
					p.Name = name
				}
				if group != "" {
					p.Group = group
				}
				if enabled != nil {
					p.Enabled = *enabled
				}
				next.Peers[i] = p
			}
			break
		}
		if !found {
			return notFound("device not found")
		}
	}
	if slices.Equal(next.Peers, s.state.Peers) {
		return nil
	}
	// Names are metadata: persist and audit them without touching the tunnel.
	if !remove && samePeerNetwork(next.Peers, s.state.Peers) {
		if err := model.Validate(next); err != nil {
			return invalid(err)
		}
		if err := s.store.SaveAudited(next, store.AuditRecord{Actor: actor, Action: "device.update", Target: id}); err != nil {
			return err
		}
		s.state = next
		return nil
	}
	action := "device.update"
	if remove {
		action = "device.delete"
	}
	return s.commitPeers(ctx, next, store.AuditRecord{Actor: actor, Action: action, Target: id})
}

// Only Name may differ here; every other peer field retains the existing
// network-application path, including key, ownership and blocking changes.
func samePeerNetwork(a, b []model.Peer) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		left, right := a[i], b[i]
		left.Name, right.Name = "", ""
		if left != right {
			return false
		}
	}
	return true
}

// Caller holds mu. Device identity and secret removal are one SQLite transaction.
func (s *Service) commitPeers(ctx context.Context, next model.State, audit store.AuditRecord) error {
	if err := model.Validate(next); err != nil {
		return invalid(err)
	}
	if err := reachableHome(next); err != nil {
		return err
	}
	s.ApplicationStarted()
	if err := s.store.SaveAudited(next, audit); err != nil {
		s.fail(err)
		return unavailable("state could not be committed; service is stopping")
	}
	for _, old := range s.state.Peers {
		unchanged := false
		for _, p := range next.Peers {
			if p.ID == old.ID && p.PublicKey == old.PublicKey {
				unchanged = true
				break
			}
		}
		if !unchanged {
			delete(s.observations, old.ID)
			delete(s.liveHandshakes, old.ID)
		}
	}
	s.state = next
	s.observationOK = false
	apply, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := s.network.Apply(apply, next); err != nil {
		s.fail(err)
		return unavailable("state saved but network apply failed; service is restarting")
	}
	s.ApplicationApplied()
	return nil
}

type ExportSnapshot struct {
	Filename string `json:"filename"`
	Config   string `json:"config"`
	Link     string `json:"link"`
	Version  string `json:"version"`
}

func (s *Service) settingsLocked() model.Settings {
	if s.state.Settings == nil {
		return model.DefaultSettings(s.network.IPv6)
	}
	result := *s.state.Settings
	result.Client = result.Client.Clone()
	return result
}
func (s *Service) UpdateSettings(actor string, next model.Settings) (model.Settings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSuperadminLocked(actor); err != nil {
		return model.Settings{}, err
	}
	if s.failed {
		return model.Settings{}, unavailable("service is stopping")
	}
	if s.state.Settings == nil || next.Revision != s.state.Settings.Revision {
		return model.Settings{}, store.ErrSettingsConflict
	}
	if err := next.Validate(); err != nil {
		return model.Settings{}, invalid(err)
	}
	expected := next.Revision
	next.Revision++
	next.Client = next.Client.Clone()
	if err := s.store.SaveSettings(next, expected); err != nil {
		return model.Settings{}, err
	}
	s.state.Settings = &next
	result := next
	result.Client = result.Client.Clone()
	return result, nil
}
func (s *Service) Healthy(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return unavailable("service is stopping")
	}
	err := s.network.Healthy(ctx)
	if err != nil {
		s.setApplication("error", false)
	} else if status := s.ApplicationStatus(); status.State == "error" && !status.Restarting {
		s.ApplicationApplied()
	}
	return err
}
func (s *Service) Watch(ctx context.Context) {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.mu.Lock()
			repaired, err := s.network.Reconcile(ctx, s.state)
			if err != nil {
				s.fail(err)
			} else if repaired {
				s.ApplicationApplied()
			}
			s.mu.Unlock()
			if err != nil {
				return
			}
			if repaired {
				slog.Warn("Network policy restored")
			}
		}
	}
}

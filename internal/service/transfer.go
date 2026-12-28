package service

import (
	"awg-panel/internal/model"
	"awg-panel/internal/portable"
	"awg-panel/internal/store"
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"time"
)

func (s *Service) requirements() portable.Requirements {
	return portable.Requirements{Protocol: "amneziawg3", UDPPort: s.config.Port, PanelPort: s.config.PanelPort, IPv6: s.network.IPv6, Subnet4: "10.8.0.0/24", Subnet6: "fd42:8::/64"}
}
func (s *Service) ExportArchive(actor string, include bool, mode, secret string) ([]byte, error) {
	var b bytes.Buffer
	if err := s.WriteArchive(&b, actor, include, mode, secret); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func (s *Service) ArchiveDirectory() string { return filepath.Dir(s.store.Path) }

func (s *Service) WriteArchive(dst io.Writer, actor string, include bool, mode, secret string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSuperadminLocked(actor); err != nil {
		return err
	}
	if s.failed {
		return unavailable("service is stopping")
	}
	if err := s.store.WriteArchive(dst, s.requirements(), include, mode, secret); err != nil {
		return err
	}
	target := "server.without-client-keys"
	if include {
		target = "server.with-client-keys"
	}
	return s.store.RecordAudit(store.AuditRecord{Actor: actor, Action: "configuration.export.prepared", Target: target})
}
func (s *Service) CheckImport(actor string, in portable.Snapshot) (string, error) {
	_, fingerprint, err := s.PreviewImport(actor, in)
	return fingerprint, err
}
func (s *Service) PreviewImport(actor string, in portable.Snapshot) (portable.Snapshot, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSuperadminLocked(actor); err != nil {
		return portable.Snapshot{}, "", err
	}
	if s.failed {
		return portable.Snapshot{}, "", unavailable("service is stopping")
	}
	if err := in.Validate(); err != nil {
		return portable.Snapshot{}, "", invalid(err)
	}

	if in.Requirements != s.requirements() {
		return portable.Snapshot{}, "", invalidMessage("protocol, UDP/panel ports, VPN subnets and effective IPv6 must match this server")
	}
	return s.store.ImportPreview()
}
func (s *Service) ImportArchive(ctx context.Context, actor string, in portable.Snapshot, fingerprint string) error {
	_, err := s.ImportSelection(ctx, actor, in, fingerprint, nil)
	return err
}
func (s *Service) InspectImport(actor string) (portable.Snapshot, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSuperadminLocked(actor); err != nil {
		return portable.Snapshot{}, "", err
	}
	if s.failed {
		return portable.Snapshot{}, "", unavailable("service is stopping")
	}
	current, fp, err := s.store.ImportPreview()
	current.Requirements = s.requirements()
	return current, fp, err
}
func (s *Service) ImportSelection(ctx context.Context, actor string, in portable.Snapshot, fingerprint string, selection *portable.Selection) (portable.Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSuperadminLocked(actor); err != nil {
		return portable.Snapshot{}, err
	}
	if s.failed {
		return portable.Snapshot{}, unavailable("service is stopping")
	}
	if selection != nil {
		current, fp, err := s.store.ImportPreview()
		if err != nil {
			return portable.Snapshot{}, err
		}
		if fp != fingerprint {
			return portable.Snapshot{}, store.ErrSettingsConflict
		}
		current.Requirements = s.requirements()
		merged, plan, err := portable.Merge(current, in, *selection)
		if err != nil {
			return portable.Snapshot{}, err
		}
		if len(plan.Warnings) > 0 && !selection.AcceptDisruption {
			return portable.Snapshot{}, invalidMessage("confirm the effects shown in the selective import preview")
		}
		in = merged
	}
	err := s.importArchiveLocked(ctx, in, fingerprint, selection != nil)
	return in, err
}
func (s *Service) importArchiveLocked(ctx context.Context, in portable.Snapshot, fingerprint string, selective bool) error {
	if s.failed {
		return unavailable("service is stopping")
	}
	if in.Requirements != s.requirements() {
		return invalidMessage("server requirements changed; preview the archive again")
	}
	if err := in.Validate(); err != nil {
		return invalid(err)
	}
	nextConfig := s.config
	nextConfig.Host = in.State.Addresses.VPNHost
	nextConfig.PublicOrigin = in.State.Addresses.PanelOrigin
	apply, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
	defer cancel()
	prepared, err := s.network.PrepareAddresses(apply, nextConfig)
	if err != nil {
		return invalidMessage("cannot resolve imported server addresses; no data changed")
	}
	oldNetwork := *s.network
	touched := false
	importSnapshot := s.store.Import
	if selective {
		importSnapshot = s.store.ImportSelected
	}
	next, err := importSnapshot(apply, in, fingerprint, func(state model.State) error {
		s.ApplicationStarted()
		touched = true
		return s.network.ApplyAddresses(apply, state, prepared)
	})
	if err != nil {
		if errors.Is(err, store.ErrImportCommit) {
			s.fail(err)
			return err
		}
		if touched {
			s.setApplication("error", false)
			restore, stop := context.WithTimeout(context.Background(), 30*time.Second)
			defer stop()
			if e := s.network.ApplyAddresses(restore, s.state, &oldNetwork); e != nil {
				s.fail(e)
				return unavailable("import failed; service is restarting with the previous database")
			}
			s.ApplicationApplied()
			return unavailable("network apply failed; previous database and network restored")
		}
		return err
	}
	if selective {
		previous := map[string]string{}
		for _, p := range s.state.Peers {
			previous[p.ID] = p.PublicKey
		}
		for _, p := range next.Peers {
			if previous[p.ID] != p.PublicKey {
				delete(s.observations, p.ID)
				delete(s.liveHandshakes, p.ID)
			}
		}
	}
	// Store import may retain references from the caller's archive.
	s.state = next.Clone()
	s.config = nextConfig
	if !selective {
		s.observations = map[string]time.Time{}
		s.liveHandshakes = map[string]time.Time{}
		s.observedAt = time.Time{}
	}
	s.observationOK = false
	s.ApplicationApplied()
	return nil
}

func (s *Service) TransferInfo(actor string) (portable.Requirements, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSuperadminLocked(actor); err != nil {
		return portable.Requirements{}, false, err
	}
	return s.requirements(), !s.failed && s.store.ImportAvailable(), nil
}

func (s *Service) ArchiveUsage(actor string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSuperadminLocked(actor); err != nil {
		return 0, err
	}
	return s.store.ArchiveUsage()
}

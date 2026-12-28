package service

import "awg-panel/internal/store"

// ExportFor checks current ownership and builds the profile and device metadata
// under one lock. Transport callers still supply authentication, CSRF and fresh
// confirmation; a prior CanAccessDevice result never authorizes this read.
func (s *Service) ExportFor(actor, id string) (Issuance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.canAccessDevice(actor, id) {
		return Issuance{}, ErrAccess
	}
	return s.auditedExportLocked(actor, id)
}

func (s *Service) auditedExportLocked(actor, id string) (Issuance, error) {
	result, err := s.exportDeviceLocked(id)
	if err != nil {
		return Issuance{}, err
	}
	// Prepared means authorized and generated, not proof of network delivery.
	if err = s.store.RecordAudit(store.AuditRecord{Actor: actor, Action: "device.export.prepared", Target: id}); err != nil {
		return Issuance{}, err
	}
	return result, nil
}

// ExportSnapshot is a trusted process-level read used by local bootstrap tools.
// Authenticated user requests must use ExportFor instead.
func (s *Service) ExportSnapshot(id string) (ExportSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	device, err := s.exportDeviceLocked(id)
	return device.ExportSnapshot, err
}

func (s *Service) exportDeviceLocked(id string) (Issuance, error) {
	if s.failed {
		return Issuance{}, unavailable("service is stopping")
	}
	for _, peer := range s.state.Peers {
		if peer.ID != id {
			continue
		}
		if peer.PrivateKey == "" {
			return Issuance{}, notFound("client private key is not stored; configuration cannot be exported")
		}
		snapshot, err := s.snapshot(peer)
		if err != nil {
			return Issuance{}, err
		}
		return Issuance{ID: peer.ID, Name: peer.Name, KeyVersion: keyVersion(peer), StoredPrivateKey: true, ExportSnapshot: snapshot}, nil
	}
	return Issuance{}, notFound("device not found")
}

// Export is the string form of the trusted bootstrap read.
func (s *Service) Export(id string, link bool) (string, error) {
	snapshot, err := s.ExportSnapshot(id)
	if err != nil {
		return "", err
	}
	if link {
		return snapshot.Link, nil
	}
	return snapshot.Config, nil
}

// BootstrapProfile selects and renders the same eligible device under one lock.
func (s *Service) BootstrapProfile() (Issuance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.state.Peers {
		if p.Group == "home" && p.Enabled && !p.AccountBlocked && p.PrivateKey != "" {
			return s.auditedExportLocked("local-owner", p.ID)
		}
	}
	return Issuance{}, notFound("no exportable home device")
}

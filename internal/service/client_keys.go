package service

import (
	"awg-panel/internal/artifact"
	"awg-panel/internal/config"
	"awg-panel/internal/model"
	"awg-panel/internal/store"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
)

type ClientProfile struct {
	State  model.State   `json:"state"`
	Peer   model.Peer    `json:"peer"`
	Config config.Config `json:"config"`
	IPv6   bool          `json:"ipv6"`
}
type PublicIssuance struct {
	Issuance
	Profile ClientProfile `json:"profile"`
}

func validateClientPublicKey(encoded string) error {
	b, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != encoded {
		return invalidMessage("public key must be a canonical Base64-encoded X25519 key")
	}
	key, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		return err
	}
	probe, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if _, err = probe.ECDH(key); err != nil {
		return invalidMessage("invalid low-order public key")
	}
	return nil
}
func (s *Service) IssuePublic(ctx context.Context, actor, owner, name, group, public, source string) (PublicIssuance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out PublicIssuance
	if s.failed {
		return out, unavailable("service is stopping")
	}
	if source != "browser" && source != "external" {
		return out, invalidMessage("choose browser or external key generation")
	}
	if source == "browser" && s.keyPolicy().Retain {
		return out, invalidMessage("browser key generation requires disabled client key storage")
	}
	if err := validateClientPublicKey(public); err != nil {
		return out, err
	}
	if owner == "" {
		owner = actor
	}
	if !s.canManageOwner(actor, owner) {
		return out, ErrAccess
	}
	account, err := s.store.Account(owner)
	if err != nil {
		return out, err
	}
	if account.Role != "superadmin" && account.DeviceCount >= account.DeviceLimit {
		return out, store.ErrDeviceQuota
	}
	next, p, err := s.prepareIssue("", name, group, "", owner)
	if err != nil {
		return out, err
	}
	p.PrivateKey = ""
	p.PublicKey = public
	next.Peers[len(next.Peers)-1] = p
	if err = model.Validate(next); err != nil {
		return out, invalid(err)
	}
	// Only an explicit allowlist of client-facing state is returned. Never send the server key.
	out.Profile = ClientProfile{State: (model.State{PublicKey: s.state.PublicKey, Profile: s.state.Profile, Settings: s.state.Settings}).Clone(), Peer: p, Config: config.Config{Host: s.config.Host, Port: s.config.Port}, IPv6: s.network.IPv6}
	template := p
	template.PrivateKey = "<YOUR_PRIVATE_KEY>"
	out.Issuance = Issuance{
		ID: p.ID, Name: p.Name, KeyVersion: keyVersion(p), StoredPrivateKey: false,
		ExportSnapshot: ExportSnapshot{
			Filename: artifact.ConfigFilename(s.state, s.config),
			Config:   artifact.Client(s.state, template, s.config, s.network.IPv6),
		},
	}
	if err = s.commitPeers(ctx, next, store.AuditRecord{Actor: actor, Action: "device.create", Target: p.ID}); err != nil {
		return PublicIssuance{}, err
	}
	return out, nil
}

package service

import (
	"awg-panel/internal/artifact"
	"awg-panel/internal/model"
	"awg-panel/internal/store"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
)

var ErrKeyConflict = errors.New("device keys changed; reload before reissuing")

type KeyPolicyView struct {
	model.KeyPolicy
	StoredKeys    int    `json:"storedKeys"`
	DeleteVersion string `json:"deleteVersion"`
}
type Issuance struct {
	KeyVersion       string `json:"keyVersion"`
	ID               string `json:"id"`
	Name             string `json:"name"`
	StoredPrivateKey bool   `json:"storedPrivateKey"`
	ExportSnapshot
}

func keyVersion(p model.Peer) string {
	hash := sha256.Sum256([]byte(p.PublicKey))
	return hex.EncodeToString(hash[:])
}
func (s *Service) snapshot(p model.Peer) (ExportSnapshot, error) {
	link, err := artifact.Link(s.state, p, s.config, s.network.IPv6)
	if err != nil {
		return ExportSnapshot{}, err
	}
	hash := sha256.Sum256([]byte(link))
	return ExportSnapshot{
		Filename: artifact.ConfigFilename(s.state, s.config),
		Config:   artifact.Client(s.state, p, s.config, s.network.IPv6),
		Link:     link,
		Version:  hex.EncodeToString(hash[:]),
	}, nil
}
func (s *Service) keyPolicy() KeyPolicyView {
	v := KeyPolicyView{KeyPolicy: model.KeyPolicy{Revision: 1, Retain: true}}
	if s.state.KeyPolicy != nil {
		v.KeyPolicy = *s.state.KeyPolicy
	}
	ids := []string{}
	for _, p := range s.state.Peers {
		if p.PrivateKey != "" {
			v.StoredKeys++
			ids = append(ids, p.ID+":"+keyVersion(p))
		}
	}
	sort.Strings(ids)
	hash := sha256.Sum256([]byte(strings.Join(ids, "\n")))
	v.DeleteVersion = hex.EncodeToString(hash[:])
	return v
}
func (s *Service) UpdateKeyPolicy(actor string, next model.KeyPolicy) (KeyPolicyView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSuperadminLocked(actor); err != nil {
		return KeyPolicyView{}, err
	}
	if s.failed {
		return KeyPolicyView{}, unavailable("service is stopping")
	}
	if next.Revision != s.keyPolicy().Revision {
		return KeyPolicyView{}, store.ErrSettingsConflict
	}
	expected := next.Revision
	next.Revision++
	if err := s.store.SaveKeyPolicy(next, expected); err != nil {
		return KeyPolicyView{}, err
	}
	s.state.KeyPolicy = &next
	return s.keyPolicy(), nil
}
func (s *Service) PurgeKeys(actor string, revision int64, version string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSuperadminLocked(actor); err != nil {
		return 0, err
	}
	if s.failed {
		return 0, unavailable("service is stopping")
	}
	current := s.keyPolicy()
	if current.Revision != revision || current.DeleteVersion != version {
		return 0, store.ErrSettingsConflict
	}
	if current.Retain {
		return 0, invalidMessage("disable key retention before deleting stored keys")
	}
	count, err := s.store.PurgeStoredKeys(revision)
	if err != nil {
		s.fail(err)
		return 0, unavailable("key deletion failed; service is restarting")
	}
	// Replace the slice so no subsequent device mutation can write the old keys back.
	next := append([]model.Peer{}, s.state.Peers...)
	for i := range next {
		next[i].PrivateKey = ""
	}
	s.state.Peers = next
	return count, nil
}

// The transient key is used only to build this response. It never enters durable
// state when retention is off. No response cache, retry token, or temporary file.
func (s *Service) Issue(ctx context.Context, id, name, group, expected string) (Issuance, error) {
	return s.IssueFor(ctx, model.BootstrapAccountID, model.BootstrapAccountID, id, name, group, expected)
}
func (s *Service) IssueFor(ctx context.Context, actor, owner, id, name, group, expected string) (Issuance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return Issuance{}, unavailable("service is stopping")
	}
	if owner == "" {
		owner = actor
	}
	if id == "" {
		if !s.canManageOwner(actor, owner) {
			return Issuance{}, ErrAccess
		}
		account, err := s.store.Account(owner)
		if err != nil {
			return Issuance{}, err
		}
		if account.Role != "superadmin" && account.DeviceCount >= account.DeviceLimit {
			return Issuance{}, store.ErrDeviceQuota
		}
	} else if !s.canAccessDevice(actor, id) {
		return Issuance{}, ErrAccess
	}
	next, p, err := s.prepareIssue(id, name, group, expected, owner)
	if err != nil {
		return Issuance{}, err
	}
	snapshot, err := s.snapshot(p)
	if err != nil {
		return Issuance{}, err
	}
	action := "device.create"
	if id != "" {
		action = "device.reissue"
	}
	if err = s.commitPeers(ctx, next, store.AuditRecord{Actor: actor, Action: action, Target: p.ID}); err != nil {
		return Issuance{}, err
	}
	return Issuance{KeyVersion: keyVersion(p), ID: p.ID, Name: p.Name, StoredPrivateKey: s.keyPolicy().Retain, ExportSnapshot: snapshot}, nil
}
func (s *Service) prepareIssue(id, name, group, expected string, owners ...string) (model.State, model.Peer, error) {
	next := s.state
	next.Peers = append([]model.Peer{}, s.state.Peers...)
	var p model.Peer
	index := -1
	if id == "" {
		if err := model.ValidateNameGroup(name, group); err != nil {
			return next, p, invalid(err)
		}
		used := map[int]bool{}
		for _, old := range next.Peers {
			used[old.Slot] = true
		}
		slot := 2
		for slot <= 254 && used[slot] {
			slot++
		}
		if slot > 254 {
			return next, p, invalidMessage("address pool is full")
		}
		var err error
		owner := model.BootstrapAccountID
		if len(owners) > 0 {
			owner = owners[0]
		}
		p, err = model.NewPeer(name, group, slot, owner)
		if err == nil && s.store != nil {
			account, e := s.store.Account(owner)
			if e != nil {
				return next, p, e
			}
			p.AccountBlocked = !account.Active
		}
		if err != nil {
			return next, p, err
		}
	} else {
		for i, old := range next.Peers {
			if old.ID == id {
				p = old
				index = i
				break
			}
		}
		if index < 0 {
			return next, p, notFound("device not found")
		}
		if expected != keyVersion(p) {
			return next, p, ErrKeyConflict
		}
		var err error
		p.PrivateKey, p.PublicKey, err = model.Keys()
		if err != nil {
			return next, p, err
		}
		p.PresharedKey = model.Secret()
	}
	stored := p
	if !s.keyPolicy().Retain {
		stored.PrivateKey = ""
	}
	if index < 0 {
		next.Peers = append(next.Peers, stored)
	} else {
		next.Peers[index] = stored
	}
	return next, p, invalid(model.Validate(next))
}

package store

import (
	"awg-panel/internal/auth"
	"awg-panel/internal/model"
	"awg-panel/internal/portable"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

var ErrImportCommit = errors.New("import commit status is uncertain; service must restart")

func (s *Store) ImportAvailable() bool {
	initialized, err := s.Initialized()
	return err == nil && initialized
}
func (s *Store) snapshot(ctx context.Context, tx *sql.Tx) (portable.Snapshot, error) {
	out := portable.Snapshot{Version: portable.Version, CreatedAt: time.Now().UTC(), ClientKeysIncluded: true, Accounts: []portable.Account{}}
	var err error
	out.State, err = loadState(ctx, tx)
	if err != nil {
		return out, err
	}
	err = s.eachAccount(ctx, tx, func(a portable.Account) error { out.Accounts = append(out.Accounts, a); return nil })
	return out, err
}

// Keep one SQLite snapshot for the entire export. Only the encrypted file
// writer runs inside this transaction, never the client connection.
func (s *Store) WriteArchive(dst io.Writer, requirements portable.Requirements, include bool, mode, secret string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	state, err := loadState(ctx, tx)
	if err != nil {
		return err
	}
	if !include {
		for i := range state.Peers {
			state.Peers[i].PrivateKey = ""
		}
	}
	meta := portable.Snapshot{Version: portable.Version, CreatedAt: time.Now().UTC(), ClientKeysIncluded: include, Requirements: requirements, State: state}
	err = portable.WriteArchive(dst, meta, func(yield func(portable.Account) error) error { return s.eachAccount(ctx, tx, yield) }, mode, secret)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) eachAccount(ctx context.Context, tx *sql.Tx, yield func(portable.Account) error) error {
	rows, err := tx.QueryContext(ctx, `SELECT a.id,a.login,a.role,a.enabled,COALESCE(a.manager_id,''),a.created_at,a.password_hash,a.note,a.device_limit,t.secret,COALESCE(t.last_step,0)
 FROM accounts a LEFT JOIN account_totp t ON a.id=t.account_id ORDER BY a.id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var a portable.Account
		var sealed []byte
		var last int64
		if err = rows.Scan(&a.ID, &a.Login, &a.Role, &a.Enabled, &a.ManagerID, &a.CreatedAt, &a.PasswordHash, &a.Note, &a.DeviceLimit, &sealed, &last); err != nil {
			return err
		}
		if sealed != nil {
			if s.mfaBox == nil {
				return fmt.Errorf("TOTP encryption unavailable")
			}
			secret, err := s.mfaBox.Decrypt(a.ID, sealed)
			if err != nil {
				return err
			}
			secret, err = auth.CanonicalTOTPSecret(secret)
			if err != nil {
				return err
			}
			m := &portable.MFA{Secret: secret, LastStep: last, RecoveryHashes: []string{}}
			hashes, err := tx.QueryContext(ctx, "SELECT hash FROM recovery_codes WHERE account_id=? ORDER BY hash", a.ID)
			if err != nil {
				return err
			}
			for hashes.Next() {
				var hash []byte
				if err = hashes.Scan(&hash); err != nil {
					hashes.Close()
					return err
				}
				m.RecoveryHashes = append(m.RecoveryHashes, base64.StdEncoding.EncodeToString(hash))
			}
			hashes.Close()
			if err = hashes.Err(); err != nil {
				return err
			}
			a.MFA = m
		}
		if err = yield(a); err != nil {
			return err
		}
	}
	return rows.Err()
}
func (s *Store) Snapshot() (portable.Snapshot, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return portable.Snapshot{}, err
	}
	defer tx.Rollback()
	out, err := s.snapshot(ctx, tx)
	if err != nil {
		return out, err
	}
	return out, tx.Commit()
}
func snapshotHash(s portable.Snapshot) string {
	s.CreatedAt = time.Time{}
	h := sha256.New()
	enc := json.NewEncoder(h)
	accounts := s.Accounts
	s.Accounts = nil
	_ = enc.Encode(s)
	for _, a := range accounts {
		_ = enc.Encode(a)
	}
	return hex.EncodeToString(h.Sum(nil))
}
func (s *Store) ImportFingerprint() (string, error) {
	_, fingerprint, err := s.ImportPreview()
	return fingerprint, err
}
func (s *Store) ImportPreview() (portable.Snapshot, string, error) {
	out, err := s.Snapshot()
	if err != nil {
		return out, "", err
	}
	return out, snapshotHash(out), nil
}

// Apply runs while SQLite still owns its transaction. On application failure the
// transaction rolls back; the service restores the previous network. A process
// crash before commit leaves the previous durable state for startup to reapply.
func (s *Store) Import(ctx context.Context, in portable.Snapshot, expected string, apply func(model.State) error) (model.State, error) {
	return s.importSnapshot(ctx, in, expected, apply, false)
}
func (s *Store) ImportSelected(ctx context.Context, in portable.Snapshot, expected string, apply func(model.State) error) (model.State, error) {
	return s.importSnapshot(ctx, in, expected, apply, true)
}
func (s *Store) importSnapshot(ctx context.Context, in portable.Snapshot, expected string, apply func(model.State) error, selective bool) (model.State, error) {

	if err := in.Validate(); err != nil {
		return model.State{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return model.State{}, err
	}
	defer tx.Rollback()
	before, err := s.snapshot(ctx, tx)
	if err != nil {
		return model.State{}, err
	}
	if snapshotHash(before) != expected {
		return model.State{}, ErrSettingsConflict
	}
	if err = resetForImport(ctx, tx, selective); err != nil {
		return model.State{}, err
	}
	if err = s.importAccounts(ctx, tx, before, in, selective); err != nil {
		return model.State{}, err
	}
	state := in.RuntimeState()
	if err = saveImportedState(ctx, tx, state, selective); err != nil {
		return model.State{}, err
	}
	state, err = loadState(ctx, tx)
	if err != nil {
		return state, err
	}
	if err = apply(state); err != nil {
		if e := tx.Rollback(); e != nil {
			return state, ErrImportCommit
		}
		return state, err
	}
	if err = tx.Commit(); err != nil {
		return state, ErrImportCommit
	}
	return state, nil
}

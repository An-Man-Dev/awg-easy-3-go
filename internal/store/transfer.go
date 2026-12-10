package store

import (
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
	rows, err := tx.QueryContext(ctx, "SELECT id,login,role,enabled,COALESCE(manager_id,''),created_at,password_hash,note,device_limit FROM accounts ORDER BY id")
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var a portable.Account
		if err = rows.Scan(&a.ID, &a.Login, &a.Role, &a.Enabled, &a.ManagerID, &a.CreatedAt, &a.PasswordHash, &a.Note, &a.DeviceLimit); err != nil {
			rows.Close()
			return out, err
		}
		out.Accounts = append(out.Accounts, a)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, err
	}
	for i, a := range out.Accounts {
		var sealed []byte
		var last int64
		err = tx.QueryRowContext(ctx, "SELECT secret,last_step FROM account_totp WHERE account_id=?", a.ID).Scan(&sealed, &last)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return out, err
		}
		if s.mfaBox == nil {
			return out, fmt.Errorf("TOTP encryption unavailable")
		}
		secret, e := s.mfaBox.Decrypt(a.ID, sealed)
		if e != nil {
			return out, e
		}
		m := &portable.MFA{Secret: secret, LastStep: last, RecoveryHashes: []string{}}
		rows, err = tx.QueryContext(ctx, "SELECT hash FROM recovery_codes WHERE account_id=? ORDER BY hash", a.ID)
		if err != nil {
			return out, err
		}
		for rows.Next() {
			var hash []byte
			if err = rows.Scan(&hash); err != nil {
				rows.Close()
				return out, err
			}
			m.RecoveryHashes = append(m.RecoveryHashes, base64.StdEncoding.EncodeToString(hash))
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return out, err
		}
		out.Accounts[i].MFA = m
	}
	return out, nil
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
	b, _ := json.Marshal(s)
	defer clear(b)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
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

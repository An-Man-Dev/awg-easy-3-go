package store

import (
	"awg-panel/internal/auth"
	"awg-panel/internal/model"
	"context"
	"errors"
	"time"
)

var ErrCredentialsChanged = errors.New("credentials changed; sign in again")

// CheckPasswordTOTP rejects invalid attempts before hashing a new password.
// Only failures are recorded here. ReplacePasswordHash must still verify and
// consume the code in the transaction that changes the password.
func (s *Store) CheckPasswordTOTP(id string, revision int64, code string, now time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := activeRevision(ctx, tx, id, revision); err != nil {
		return err
	}
	_, matched, err := s.matchTOTP(ctx, tx, id, code, now)
	if err != nil {
		return err
	}
	if !matched {
		return proofFailure(tx, failedAttempt(ctx, tx, id, now))
	}
	return nil
}

// Compare-and-swap prevents overwriting a password changed after verification.
func (s *Store) ReplacePassword(id, expected, password string, proofs ...string) error {
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	return s.ReplacePasswordHash(id, expected, hash, proofs...)
}

// ReplacePasswordHash commits a precomputed password and consumes any required
// second factor in the same transaction.
func (s *Store) ReplacePasswordHash(id, expected, hash string, proofs ...string) error {
	if !auth.ValidPasswordHash(hash) {
		return errors.New("invalid password hash")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var enabled bool
	if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM account_totp WHERE account_id=?)", id).Scan(&enabled); err != nil {
		return err
	}
	if enabled {
		proof := ""
		if len(proofs) > 0 {
			proof = proofs[0]
		}
		if err = s.consumeFactor(ctx, tx, id, proof, time.Now()); err != nil {
			return proofFailure(tx, err)
		}
	}
	result, err := tx.ExecContext(ctx, "UPDATE accounts SET password_hash=?,revision=revision+1 WHERE id=? AND password_hash=? AND enabled=1", hash, id, expected)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrCredentialsChanged
	}
	if err = writeAudit(ctx, tx, AuditRecord{Actor: id, Action: "account.password", Target: id}); err != nil {
		return err
	}
	return tx.Commit()
}

// RecoverAdminPassword is only for the offline CLI, with the exclusive store lock.
func (s *Store) RecoverAdminPassword(password string) error {
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, "UPDATE accounts SET password_hash=?,revision=revision+1 WHERE id=? AND role='superadmin' AND enabled=1", hash, model.BootstrapAccountID)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrCredentialsChanged
	}
	if err = writeAudit(ctx, tx, AuditRecord{Actor: "local-owner", Action: "account.password.recover", Target: model.BootstrapAccountID}); err != nil {
		return err
	}
	return tx.Commit()
}

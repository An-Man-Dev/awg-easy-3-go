package store

import (
	"context"
	"time"
)

// RecordAudit records an observation which has no accompanying state mutation.
// Mutation events still belong in the transaction that changes the state.
func (s *Store) RecordAudit(a AuditRecord) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = writeAudit(ctx, tx, a); err != nil {
		return err
	}
	return tx.Commit()
}

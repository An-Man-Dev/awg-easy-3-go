package store

import (
	"awg-panel/internal/auth"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

type Store struct {
	mfaBox *auth.SecretBox
	Path   string
	db     *sql.DB
	lock   *os.File
}

// Check the directory entry before SQLite follows it or startup changes the
// directory. Keep O_NOFOLLOW and the descriptor checks in privateFile too.
func checkDatabasePath(path string, create bool) error {
	info, err := os.Lstat(path)
	if create && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("panel.db must be a regular file, not a symlink or special file")
	}
	if !create && info.Size() == 0 {
		return errors.New("empty database; initialization required")
	}
	return nil
}

func privateFile(path string, create bool) (*os.File, error) {
	flags := os.O_RDWR | syscall.O_NOFOLLOW
	if create {
		flags |= os.O_CREATE
	}
	f, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("storage path must be a regular file")
	}
	if err == nil && !create && info.Size() == 0 {
		err = errors.New("empty database; initialization required")
	}
	if err == nil {
		err = f.Chmod(0600)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Open permits database creation during explicit initialization.
func Open(dir string) (*Store, error) { return openStore(dir, true) }

// OpenExisting never creates panel.db or initializes an empty database.
func OpenExisting(dir string) (*Store, error) { return openStore(dir, false) }

func openStore(dir string, create bool) (_ *Store, err error) {
	dir, err = filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "panel.db")
	if err = checkDatabasePath(path, create); err != nil {
		return nil, err
	}
	if create {
		if err = os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	if err = os.Chmod(dir, 0700); err != nil {
		return nil, err
	}
	lock, err := privateFile(filepath.Join(dir, ".lock"), true)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("another panel instance owns the state: %w", err)
	}
	s := &Store{Path: path, lock: lock}
	defer func() {
		if err != nil {
			s.Close()
		}
	}()
	if _, e := os.Lstat(filepath.Join(dir, "state.json")); e == nil {
		return nil, fmt.Errorf("legacy state.json found: JSON migration is not supported; keep the old data and use a new data directory for this alpha version")
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	f, err := privateFile(s.Path, create)
	if err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	// A single connection and the existing process lock serialize this small
	// control plane. DELETE/FULL avoids retained WAL copies of client secrets.
	// SQLite's native allocations are outside Go's GOMEMLIMIT: cap its page cache.
	uri := url.URL{Scheme: "file", Path: s.Path}
	q := url.Values{"mode": {"rw"}, "_foreign_keys": {"on"}, "_busy_timeout": {"3000"}, "_synchronous": {"FULL"}, "_secure_delete": {"on"}, "_cache_size": {"-1024"}, "_txlock": {"immediate"}}
	uri.RawQuery = q.Encode()
	s.db, err = sql.Open("sqlite3", uri.String())
	if err != nil {
		return nil, err
	}
	s.db.SetMaxOpenConns(1)
	s.db.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err = s.prepare(ctx, create); err != nil {
		return nil, fmt.Errorf("open SQLite state: %w", err)
	}
	return s, nil
}

func (s *Store) prepare(ctx context.Context, create bool) error {
	var version, appID int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if err := s.db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&appID); err != nil {
		return err
	}
	if version == 0 && appID == 0 {
		if !create {
			return errors.New("uninitialized database")
		}
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master").Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return fmt.Errorf("unrecognized database; refusing initialization")
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err = tx.ExecContext(ctx, schema); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version=%d; PRAGMA application_id=%d", schemaVersion, applicationID)); err != nil {
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
	} else if version != schemaVersion || appID != applicationID {
		return fmt.Errorf("unsupported database schema or application (version %d); no automatic migration is available", version)
	}
	var check string
	if err := s.db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&check); err != nil {
		return err
	}
	if check != "ok" {
		return fmt.Errorf("database integrity check failed")
	}
	rows, err := s.db.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	bad := rows.Next()
	rowErr := rows.Err()
	rows.Close()
	if rowErr != nil {
		return rowErr
	}
	if bad {
		return fmt.Errorf("database contains invalid ownership references")
	}
	present, err := checkAuditLogins(ctx, s.db)
	if err != nil {
		return err
	}
	var journal string
	if err = s.db.QueryRowContext(ctx, "PRAGMA journal_mode=DELETE").Scan(&journal); err != nil {
		return err
	}
	if journal != "delete" {
		return fmt.Errorf("cannot enable rollback journal")
	}
	if !present {
		if _, err = s.db.ExecContext(ctx, auditLoginsSchema); err != nil {
			return err
		}
	}
	_, err = s.db.ExecContext(ctx, "PRAGMA temp_store=MEMORY")
	return err
}

func (s *Store) Close() error {
	var err error
	if s.db != nil {
		err = s.db.Close()
	}
	if s.lock != nil {
		err = errors.Join(err, s.lock.Close())
	}
	return err
}

// Earlier schema-10 databases lack this optional table. Preflight must not
// create it, but both preflight and startup must reject an incompatible one.
const auditLoginsSchema = `CREATE TABLE audit_logins (
        event_id INTEGER PRIMARY KEY REFERENCES audit(id) ON DELETE CASCADE,
        login TEXT NOT NULL
    ) STRICT`

func checkAuditLogins(ctx context.Context, db interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (bool, error) {
	var ddl string
	err := db.QueryRowContext(ctx, "SELECT sql FROM sqlite_master WHERE name='audit_logins' COLLATE NOCASE AND type IN ('table','view','index')").Scan(&ddl)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if ddl != auditLoginsSchema {
		return false, errors.New("incompatible schema object for audit_logins")
	}
	return true, nil
}

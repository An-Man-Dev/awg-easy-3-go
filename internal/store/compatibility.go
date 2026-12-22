package store

import (
	"awg-panel/internal/auth"
	"awg-panel/internal/model"
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// CheckCompatibility opens existing state read-only, without initialization,
// migrations or taking ownership from a running panel. Installers call it with
// the candidate binary before changing any installed component.
func CheckCompatibility(dir string) error {
	return CheckCompatibilityWithKey(dir, "")
}
func CheckCompatibilityWithKey(dir, keyPath string) error {
	path, err := filepath.Abs(filepath.Join(dir, "panel.db"))
	if err != nil {
		return err
	}
	if err = checkDatabasePath(path, false); err != nil {
		return err
	}
	uri := url.URL{Scheme: "file", Path: path}
	uri.RawQuery = url.Values{"mode": {"ro"}, "_busy_timeout": {"3000"}}.Encode()
	db, err := sql.Open("sqlite3", uri.String())
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version, appID int
	if err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if err = tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&appID); err != nil {
		return err
	}
	if version != schemaVersion || appID != applicationID {
		return fmt.Errorf("unsupported database schema or application (version %d); installation unchanged", version)
	}
	var check string
	if err = tx.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&check); err != nil {
		return err
	}
	if check != "ok" {
		return fmt.Errorf("database integrity check failed")
	}
	var invalid bool
	if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)").Scan(&invalid); err != nil {
		return err
	}
	if invalid {
		return fmt.Errorf("invalid database ownership references")
	}
	// Compare every table and column against a clean schema, including tables
	// that may be empty and are not read by loadState.
	expected, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		return err
	}
	defer expected.Close()
	if _, err = expected.ExecContext(ctx, schema); err != nil {
		return err
	}
	rows, err := expected.QueryContext(ctx, "SELECT name,sql FROM sqlite_master WHERE type IN ('table','index','trigger') AND sql IS NOT NULL")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var table, want, got string
		if err = rows.Scan(&table, &want); err != nil {
			return err
		}
		if err = tx.QueryRowContext(ctx, "SELECT sql FROM sqlite_master WHERE name=?", table).Scan(&got); err != nil || got != want {
			return fmt.Errorf("incompatible schema object for %s", table)
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if _, err = checkAuditLogins(ctx, tx); err != nil {
		return err
	}
	if _, err = loadState(ctx, tx); err != nil {
		return err
	}
	var hash string
	if err = tx.QueryRowContext(ctx, "SELECT password_hash FROM accounts WHERE id=? AND role='superadmin' AND enabled=1", model.BootstrapAccountID).Scan(&hash); err != nil || !auth.ValidPasswordHash(hash) {
		return fmt.Errorf("superadministrator unavailable")
	}
	if keyPath == "" {
		keyPath = filepath.Join(dir, "totp.key")
	}
	f, err := os.OpenFile(keyPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if os.IsNotExist(err) {
		var hasFactors bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM account_totp)").Scan(&hasFactors); err != nil {
			return err
		}
		if hasFactors {
			return fmt.Errorf("TOTP encryption key is missing")
		}
		return nil
	}
	if err != nil {
		return err
	}
	return (&Store{}).loadMFAKey(f, tx)
}

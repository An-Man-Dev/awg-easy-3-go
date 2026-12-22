package store

import (
	"awg-panel/internal/model"
	"os"
	"path/filepath"
	"testing"
)

func TestCompatibilityDoesNotInitializeOrMigrate(t *testing.T) {
	dir := t.TempDir()
	if err := CheckCompatibility(dir); err == nil {
		t.Fatal("missing database accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "panel.db")); !os.IsNotExist(err) {
		t.Fatal("preflight created state")
	}
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if CheckCompatibility(dir) == nil {
		t.Fatal("uninitialized database accepted")
	}
	if err = st.Initialize("fixture-password", false, model.Addresses{Revision: 1, VPNHost: "vpn.example.com"}); err != nil {
		t.Fatal(err)
	}
	if err = CheckCompatibility(dir); err != nil {
		t.Fatal(err)
	}
	if _, err = st.db.Exec("ALTER TABLE audit RENAME COLUMN actor TO missing"); err != nil {
		t.Fatal(err)
	}
	if CheckCompatibility(dir) == nil {
		t.Fatal("incompatible columns accepted")
	}
	if _, err = st.db.Exec("PRAGMA user_version=999"); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(st.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err = CheckCompatibility(dir); err == nil {
		t.Fatal("unsupported schema accepted")
	}
	after, err := os.ReadFile(st.Path)
	if err != nil || string(before) != string(after) {
		t.Fatal("preflight modified state", err)
	}
}

func TestCompatibilityRequiresTriggersAndFactorKey(t *testing.T) {
	st, _, _ := enrolled(t)
	dir := filepath.Dir(st.Path)
	if err := CheckCompatibility(dir); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")
	if CheckCompatibilityWithKey(dir, missing) == nil {
		t.Fatal("missing key accepted")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("created a key")
	}
	if err := os.WriteFile(missing, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if CheckCompatibilityWithKey(dir, missing) == nil {
		t.Fatal("wrong key accepted")
	}
	if _, err := st.db.Exec("DROP TRIGGER enforce_key_retention"); err != nil {
		t.Fatal(err)
	}
	if CheckCompatibility(dir) == nil {
		t.Fatal("missing trigger accepted")
	}
}

func TestOpenExistingDoesNotInitialize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "panel.db")
	if s, err := OpenExisting(dir); err == nil {
		s.Close()
		t.Fatal("opened missing database")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("created database", err)
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if s, err := OpenExisting(dir); err == nil {
		s.Close()
		t.Fatal("opened empty database")
	}
	if info, err := os.Stat(path); err != nil || info.Size() != 0 {
		t.Fatal("changed empty database", err)
	}
}

func TestCompatibilityAuditLogins(t *testing.T) {
	st := initialized(t)
	dir := filepath.Dir(st.Path)
	if _, err := st.db.Exec("DROP TABLE audit_logins"); err != nil {
		t.Fatal(err)
	}
	if err := CheckCompatibility(dir); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := st.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='audit_logins'").Scan(&count); err != nil || count != 0 {
		t.Fatal("preflight modified schema", err)
	}
	st.Close()
	reopened, err := OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err = reopened.db.Exec("ALTER TABLE audit_logins RENAME COLUMN login TO missing"); err != nil {
		t.Fatal(err)
	}
	if CheckCompatibility(dir) == nil {
		t.Fatal("preflight accepted invalid audit_logins")
	}
	reopened.Close()
	if s, err := OpenExisting(dir); err == nil {
		s.Close()
		t.Fatal("startup accepted invalid audit_logins")
	}
}

func TestInvalidDatabasePathLeavesDirectoryUntouched(t *testing.T) {
	target := initialized(t)
	target.Close()
	if err := CheckCompatibility(filepath.Dir(target.Path)); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"missing", "empty", "directory", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0750); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "panel.db")
			var err error
			switch kind {
			case "empty":
				err = os.WriteFile(path, nil, 0600)
			case "directory":
				err = os.Mkdir(path, 0700)
			case "symlink":
				err = os.Symlink(target.Path, path)
			}
			if err != nil {
				t.Fatal(err)
			}
			if CheckCompatibility(dir) == nil {
				t.Fatal("preflight accepted invalid database path")
			}
			if st, err := OpenExisting(dir); err == nil {
				st.Close()
				t.Fatal("startup accepted invalid database path")
			}
			if kind == "symlink" || kind == "directory" {
				if st, err := Open(dir); err == nil {
					st.Close()
					t.Fatal("initialization accepted invalid database path")
				}
			}
			info, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0750 {
				t.Errorf("directory permissions changed to %o", info.Mode().Perm())
			}
			if _, err := os.Lstat(filepath.Join(dir, ".lock")); !os.IsNotExist(err) {
				t.Fatalf("expected no lock file, got %v", err)
			}
		})
	}
}

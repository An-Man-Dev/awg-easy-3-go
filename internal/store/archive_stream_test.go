package store

import (
	"context"
	"encoding/base64"
	"io"
	"os"
	"strings"
	"testing"

	"awg-panel/internal/model"
	"awg-panel/internal/portable"
)

func TestLargeArchiveRoundTripAndSuspension(t *testing.T) {
	src := initialized(t)
	requirements := transferSnapshot(t, src).Requirements
	// Existing installations can exceed the old estimate even with short notes.
	_, err := src.db.Exec(`WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i<?)
 INSERT INTO accounts(id,login,role,enabled,password_hash,created_at,note)
 SELECT 'id'||i,'admin'||i,'admin',1,password_hash,created_at,? FROM seq, accounts WHERE role='superadmin'`, portable.MaxAccounts-1, strings.Repeat("x", 600))
	if err != nil {
		t.Fatal(err)
	}
	actor := model.BootstrapAccountID
	a, err := src.Account("id1")
	if err != nil {
		t.Fatal(err)
	}
	a.Enabled = false
	a, err = src.WriteAccount(actor, a, "", false)
	if err != nil {
		t.Fatal(err)
	}
	a.Note = ""
	if _, err = src.WriteAccount(actor, a, "", false); err != nil {
		t.Fatal(err)
	}
	// Exercise the largest JSON expansion allowed by the 2,000 byte note limit.
	if _, err = src.db.Exec("UPDATE accounts SET note=? WHERE id<>'id1'", strings.Repeat("<", 2000)); err != nil {
		t.Fatal(err)
	}
	file, err := os.CreateTemp(t.TempDir(), "encrypted-*")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err = src.WriteArchive(file, requirements, true, "key", key); err != nil {
		t.Fatal(err)
	}
	size, err := file.Seek(0, io.SeekCurrent)
	if err != nil || size <= 8<<20 || size > portable.MaxSize {
		t.Fatal(size, err)
	}
	t.Logf("encrypted archive: %d bytes", size)
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	snap, err := portable.ReadArchive(file, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Accounts) != portable.MaxAccounts {
		t.Fatal("missing accounts")
	}
	dst := initialized(t)
	fp, err := dst.ImportFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = dst.Import(context.Background(), snap, fp, func(model.State) error { return nil }); err != nil {
		t.Fatal(err)
	}
	got, err := dst.Account("id1")
	if err != nil || got.Enabled || got.Note != "" {
		t.Fatal("suspension or note change lost", err)
	}
}

package httpapi

import (
	"bytes"
	"io"
	"net/http/httptest"
	"os"
	"testing"
)

func TestUploadOnlyStoresCiphertext(t *testing.T) {
	dir := t.TempDir()
	a, err := newArchiveIO(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer a.file.Close()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("temporary file retains a path", err)
	}
	// Not even a mistakenly uploaded plaintext file may reach disk as-is.
	plain := bytes.Repeat([]byte("arbitrary upload"), 10000)
	body := append([]byte{0, 0, 0, 2, 123, 125}, plain...)
	r := httptest.NewRequest("POST", "/api/transfer/preview", bytes.NewReader(body))
	r.Header.Set("Content-Type", transferMediaType)
	if _, err = a.receive(r); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, len(plain))
	if _, err = a.file.ReadAt(raw, 0); err != nil || bytes.Contains(raw, plain[:32]) {
		t.Fatal("plaintext on disk", err)
	}
	got, err := io.ReadAll(a.upload)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatal("staged upload differs", err)
	}
}

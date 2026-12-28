package network

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateRuntimeDir(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "runtime")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := privateRuntimeDir(dir); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatal(info, err)
	}
	link := filepath.Join(root, "link")
	if err = os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if privateRuntimeDir(link) == nil {
		t.Fatal("runtime symlink accepted")
	}
}

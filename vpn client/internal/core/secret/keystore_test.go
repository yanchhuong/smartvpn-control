package secret

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileStoreCreateAndLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	s := FileStore{Dir: dir}

	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load before Create: error = %v, want ErrNotFound", err)
	}
	k, err := s.Create()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()

	assertMode(t, dir, 0o700)
	assertMode(t, s.path(), 0o600)

	before, err := os.ReadFile(s.path())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(before), "\n") || len(strings.TrimSpace(string(before))) != 44 {
		t.Fatalf("key file is not one base64 key and a newline (%d bytes)", len(before))
	}

	if _, err := s.Create(); !errors.Is(err, ErrExists) {
		t.Fatalf("second Create: error = %v, want ErrExists", err)
	}
	after, _ := os.ReadFile(s.path())
	if string(after) != string(before) {
		t.Fatal("second Create changed the stored key")
	}

	loaded, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Wipe()
	if loaded.PublicKey() != k.PublicKey() {
		t.Fatal("loaded key does not match the created key")
	}
}

func TestFileStoreRefusesLoosePermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	s := FileStore{Dir: dir}
	k, err := s.Create()
	if err != nil {
		t.Fatal(err)
	}
	k.Wipe()

	for _, tc := range []struct {
		path string
		mode os.FileMode
		ok   os.FileMode
	}{
		{s.path(), 0o640, 0o600},
		{s.path(), 0o604, 0o600},
		{dir, 0o750, 0o700},
		{dir, 0o701, 0o700},
	} {
		if err := os.Chmod(tc.path, tc.mode); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Load(); err == nil || !strings.Contains(err.Error(), "permissions") {
			t.Errorf("Load with %s at %04o: error = %v, want a permissions refusal", filepath.Base(tc.path), tc.mode, err)
		}
		if err := os.Chmod(tc.path, tc.ok); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Load(); err != nil {
		t.Fatalf("Load after restoring permissions: %v", err)
	}
}

func TestFileStoreRefusesSymlinks(t *testing.T) {
	real := filepath.Join(t.TempDir(), "real")
	k, err := FileStore{Dir: real}.Create()
	if err != nil {
		t.Fatal(err)
	}
	k.Wipe()

	// A symlinked folder.
	linkDir := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(real, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := (FileStore{Dir: linkDir}).Load(); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("symlinked folder: error = %v", err)
	}

	// A symlinked key file inside a private folder.
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(real, keyFile), filepath.Join(dir, keyFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := (FileStore{Dir: dir}).Load(); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("symlinked key file: error = %v", err)
	}
}

func TestFileStoreRefusesExistingLooseFolder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := (FileStore{Dir: dir}).Create(); err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("Create in a 0755 folder: error = %v, want a permissions refusal", err)
	}
	if _, err := os.Stat(filepath.Join(dir, keyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a key file was written into a folder others can read")
	}
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s has mode %04o, want %04o", path, got, want)
	}
}

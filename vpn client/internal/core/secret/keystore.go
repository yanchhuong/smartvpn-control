package secret

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// DefaultDir is where the engine keeps its keys on Linux.
const DefaultDir = "/var/lib/smart-vpn"

const (
	keyFile      = "wireguard.key"
	identityFile = "identity.key"
)

// ErrExists is returned by Create and CreateIdentity when a key is already
// stored. Replacing a key is key rotation, which needs its own deliberate flow.
var ErrExists = errors.New("a private key already exists; key rotation is not part of this tool yet")

// ErrNotFound is returned by Load when no key has been created yet, and by
// ReadFile when the file does not exist.
var ErrNotFound = errors.New("no private key yet; run keygen first")

// ErrIdentityNotFound is returned by LoadIdentity when this machine has no
// identity key yet. enroll creates it.
var ErrIdentityNotFound = errors.New("no identity key yet; this machine has not been enrolled")

// FileStore keeps private keys in files that only their owner can read, in a
// folder only its owner can enter. The keys never leave this machine.
//
// It holds the WireGuard key (wireguard.key) and the identity key
// (identity.key), both as base64 of the raw 32 bytes. ReadFile and WriteFile
// keep other files that are not secret but must not be changed by others,
// such as the enrollment record.
type FileStore struct {
	Dir string
}

func (s FileStore) path() string { return s.file(keyFile) }

func (s FileStore) file(name string) string { return filepath.Join(s.Dir, name) }

// Create generates a WireGuard key pair and stores the private key. It
// refuses to overwrite an existing key. It returns only the private key's
// holder; the caller should share PublicKey() and nothing else.
func (s FileStore) Create() (PrivateKey, error) {
	if err := s.ensureDir(); err != nil {
		return PrivateKey{}, err
	}
	key, err := Generate()
	if err != nil {
		return PrivateKey{}, err
	}
	encoded := key.encode() // base64, the format wg uses
	err = s.createFile(keyFile, encoded)
	clear(encoded)
	if err != nil {
		key.Wipe()
		return PrivateKey{}, err
	}
	return key, nil
}

// Load reads the stored WireGuard private key. Like ssh, it refuses a key
// file or folder that others could read or change.
func (s FileStore) Load() (PrivateKey, error) {
	raw, err := s.readPrivate(keyFile)
	if err != nil {
		return PrivateKey{}, err
	}
	key, err := decode(bytes.TrimSpace(raw))
	clear(raw)
	return key, err
}

// CreateIdentity generates the device's Ed25519 identity key pair
// (D-SVPN-016) and stores the private key. Like Create, it never replaces an
// existing key.
func (s FileStore) CreateIdentity() (IdentityKey, error) {
	if err := s.ensureDir(); err != nil {
		return IdentityKey{}, err
	}
	key, err := GenerateIdentity()
	if err != nil {
		return IdentityKey{}, err
	}
	encoded := key.encode()
	err = s.createFile(identityFile, encoded)
	clear(encoded)
	if err != nil {
		key.Wipe()
		return IdentityKey{}, err
	}
	return key, nil
}

// LoadIdentity reads the stored identity key, with the same checks as Load.
func (s FileStore) LoadIdentity() (IdentityKey, error) {
	raw, err := s.readPrivate(identityFile)
	if errors.Is(err, ErrNotFound) {
		return IdentityKey{}, ErrIdentityNotFound
	}
	if err != nil {
		return IdentityKey{}, err
	}
	key, err := decodeIdentity(bytes.TrimSpace(raw))
	clear(raw)
	return key, err
}

// WriteFile stores a file that is not secret but that only this machine's
// engine may change, such as the enrollment record. It replaces the file in
// one step, so a crash leaves the old or the new content, never a mix. It
// cannot be used to replace a key.
func (s FileStore) WriteFile(name string, data []byte) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := s.ensureDir(); err != nil {
		return err
	}
	tmp := s.file("." + name + ".new")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := s.createFile("."+name+".new", data); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := os.Rename(tmp, s.file(name)); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write %s: %w", name, err)
	}
	if d, err := os.Open(s.Dir); err == nil {
		_ = d.Sync() // make the rename itself durable; best effort
		_ = d.Close()
	}
	return nil
}

// ReadFile reads a file written by WriteFile, with the same ownership and
// permission checks as the keys. It returns ErrNotFound if there is none.
func (s FileStore) ReadFile(name string) ([]byte, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	return s.readPrivate(name)
}

// RemoveFile deletes a file written by WriteFile. A file that does not exist
// is not an error. Private keys cannot be removed this way.
func (s FileStore) RemoveFile(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := checkPrivate(s.Dir, true); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	if err := os.Remove(s.file(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", name, err)
	}
	return nil
}

func checkName(name string) error {
	if name == "" || name != filepath.Base(name) || strings.HasPrefix(name, ".") || name == keyFile || name == identityFile {
		return fmt.Errorf("secret: %q cannot be stored here", name)
	}
	return nil
}

// ensureDir creates the folder if needed and refuses one others can enter.
func (s FileStore) ensureDir() error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("create key folder: %w", err)
	}
	return checkPrivate(s.Dir, true)
}

// createFile writes a new file that only its owner can read. It refuses to
// replace an existing file and returns ErrExists instead.
func (s FileStore) createFile(name string, data []byte) error {
	p := s.file(name)
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return ErrExists
	}
	if err != nil {
		return fmt.Errorf("create %s: %w", name, err)
	}
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		_ = os.Remove(p)
		return fmt.Errorf("write %s: %w", name, err)
	}
	return nil
}

// readPrivate checks the folder and the file, then reads the file. The
// caller must clear the result if it is secret.
func (s FileStore) readPrivate(name string) ([]byte, error) {
	if err := checkPrivate(s.Dir, true); err != nil {
		return nil, err
	}
	if err := checkPrivate(s.file(name), false); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(s.file(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	return raw, nil
}

// checkPrivate refuses paths that are not owned by the current user or that
// grant any access to group or others.
func checkPrivate(path string, wantDir bool) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("check %s: %w", path, err)
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("refusing %s: it is a symbolic link", path)
	}
	if wantDir != info.IsDir() {
		return fmt.Errorf("refusing %s: unexpected file type", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("refusing %s: permissions %04o let other users in; it must be %04o", path, perm, map[bool]fs.FileMode{true: 0o700, false: 0o600}[wantDir])
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("refusing %s: owned by another user", path)
	}
	return nil
}

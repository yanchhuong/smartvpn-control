package secret

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// identityLeaks returns the forms the identity key could take if it escaped:
// the seed and the 64-byte expanded private key, in the usual encodings.
func identityLeaks(t *testing.T, k IdentityKey) []string {
	t.Helper()
	seed := k.ref()[:]
	expanded := ed25519.NewKeyFromSeed(seed)
	var forms []string
	for _, raw := range [][]byte{seed, expanded} {
		h := hex.EncodeToString(raw)
		forms = append(forms, h, strings.ToUpper(h), string(raw), fmt.Sprint(raw),
			base64.StdEncoding.EncodeToString(raw), base64.RawURLEncoding.EncodeToString(raw))
	}
	return forms
}

func TestIdentityKeySignsAndVerifies(t *testing.T) {
	k, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	pub := k.PublicKey()
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public key is %d bytes", len(pub))
	}
	msg := []byte("smartvpn-device-enroll-v1\nexample")
	sig, err := k.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, msg, sig) {
		t.Fatal("signature does not verify with the public key")
	}
	if ed25519.Verify(pub, append(msg, '!'), sig) {
		t.Fatal("signature verifies for a different message")
	}
	pub[0] ^= 0xff // changing the returned key must not change the key held
	if bytes.Equal(pub, k.PublicKey()) {
		t.Fatal("PublicKey returned shared memory")
	}
}

func TestIdentityKeyNeverPrintsLogsOrEncodes(t *testing.T) {
	k, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	forms := identityLeaks(t, k)

	type exported struct{ Key IdentityKey }
	type hidden struct{ key IdentityKey }
	type nested struct{ Inner hidden }
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T", "%p", "%t", "%e", "%c", "%U", "%b", "%o"} {
		for name, v := range map[string]any{
			"value": k, "pointer": &k, "exported": exported{k}, "hidden": hidden{k},
			"&hidden": &hidden{k}, "nested": nested{hidden{k}}, "slice": []IdentityKey{k}, "map": map[string]IdentityKey{"k": k},
		} {
			assertNoLeak(t, name+" "+verb, fmt.Sprintf(verb, v), forms)
		}
	}
	if got := fmt.Sprint(k); got != Redacted {
		t.Errorf("fmt.Sprint(identity key) = %q", got)
	}

	for name, h := range map[string]func(*bytes.Buffer) slog.Handler{
		"text": func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
		"json": func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
	} {
		var buf bytes.Buffer
		log := slog.New(h(&buf))
		log.Info("event", "a", k, "b", &k, "c", exported{k}, "d", hidden{k}, slog.Any("e", []IdentityKey{k}))
		assertNoLeak(t, name+" handler", buf.String(), forms)
	}

	if _, err := json.Marshal(struct{ K IdentityKey }{k}); !errors.Is(err, ErrMarshal) {
		t.Errorf("json.Marshal error = %v, want ErrMarshal", err)
	}
	if _, err := k.MarshalText(); !errors.Is(err, ErrMarshal) {
		t.Errorf("MarshalText error = %v", err)
	}
	if _, err := k.MarshalBinary(); !errors.Is(err, ErrMarshal) {
		t.Errorf("MarshalBinary error = %v", err)
	}

	k.Wipe()
	if !k.IsZero() || k.PublicKey() != nil {
		t.Fatal("identity key still usable after Wipe")
	}
	if _, err := k.Sign([]byte("x")); err == nil {
		t.Fatal("a wiped key signed")
	}
}

func TestIdentityStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	s := FileStore{Dir: dir}
	if _, err := s.LoadIdentity(); !errors.Is(err, ErrIdentityNotFound) {
		t.Fatalf("LoadIdentity before CreateIdentity: %v", err)
	}
	k, err := s.CreateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	assertMode(t, dir, 0o700)
	assertMode(t, s.file(identityFile), 0o600)

	before, _ := os.ReadFile(s.file(identityFile))
	if len(strings.TrimSpace(string(before))) != 44 {
		t.Fatalf("identity key file is not one base64 seed and a newline (%d bytes)", len(before))
	}
	if _, err := s.CreateIdentity(); !errors.Is(err, ErrExists) {
		t.Fatalf("second CreateIdentity: %v, want ErrExists", err)
	}
	if after, _ := os.ReadFile(s.file(identityFile)); !bytes.Equal(after, before) {
		t.Fatal("second CreateIdentity changed the stored key")
	}
	loaded, err := s.LoadIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Wipe()
	if !bytes.Equal(loaded.PublicKey(), k.PublicKey()) {
		t.Fatal("loaded identity key does not match")
	}

	// The WireGuard key is separate: creating one does not touch the other.
	wg, err := s.Create()
	if err != nil {
		t.Fatal(err)
	}
	wg.Wipe()
	if after, _ := os.ReadFile(s.file(identityFile)); !bytes.Equal(after, before) {
		t.Fatal("creating the WireGuard key changed the identity key")
	}

	if err := os.Chmod(s.file(identityFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadIdentity(); err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("LoadIdentity of a 0644 file: %v", err)
	}
	if err := os.WriteFile(s.file(identityFile), []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadIdentity(); err == nil || strings.Contains(err.Error(), "not a key") {
		t.Fatalf("LoadIdentity of a broken file: %v (and the error must not echo the file)", err)
	}
}

func TestProtectedFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	s := FileStore{Dir: dir}
	if _, err := s.ReadFile("enrollment.json"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ReadFile of a missing file: %v", err)
	}
	if err := s.WriteFile("enrollment.json", []byte(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}
	assertMode(t, s.file("enrollment.json"), 0o600)
	if err := s.WriteFile("enrollment.json", []byte(`{"a":2}`)); err != nil {
		t.Fatalf("WriteFile must replace the file: %v", err)
	}
	if got, err := s.ReadFile("enrollment.json"); err != nil || string(got) != `{"a":2}` {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("folder holds %d entries, want only the file (no temporary file left)", len(entries))
	}
	for _, name := range []string{keyFile, identityFile, "../x", "a/b", "", ".hidden"} {
		if err := s.WriteFile(name, []byte("x")); err == nil {
			t.Errorf("WriteFile(%q) was allowed", name)
		}
	}
	if err := os.Chmod(s.file("enrollment.json"), 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadFile("enrollment.json"); err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("ReadFile of a 0666 file: %v", err)
	}
}

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"smartvpn/engine/internal/core/trust"
)

const pass = "harbor violet seven candle mango"

var now = time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)

func offline(t *testing.T) {
	t.Helper()
	saved, savedClock := networkUp, clock
	networkUp = func() ([]string, error) { return nil, nil }
	clock = func() time.Time { return now }
	t.Cleanup(func() { networkUp, clock = saved, savedClock })
}

type result struct {
	code        int
	out, errOut string
}

func runTool(stdin string, args ...string) result {
	var out, errOut bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errOut)
	return result{code, out.String(), errOut.String()}
}

func makeRoot(t *testing.T) (dir string, pub ed25519.PublicKey) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "root")
	r := runTool(pass+"\n", "new-root", "-out", dir)
	if r.code != exitOK {
		t.Fatalf("new-root: exit %d\n%s%s", r.code, r.out, r.errOut)
	}
	text, _ := os.ReadFile(filepath.Join(dir, rootPubFile))
	pub, err := trust.ParsePublicKey(strings.TrimSpace(string(text)))
	if err != nil {
		t.Fatal(err)
	}
	return dir, pub
}

type onlineKey struct {
	pub ed25519.PublicKey
	kid string
}

func newOnlineKey(t *testing.T) onlineKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return onlineKey{pub, trust.KeyID(pub)}
}

func (k onlineKey) entry(purpose string, from, to time.Time) map[string]any {
	return map[string]any{"kid": k.kid, "purpose": purpose, "publicKey": base64.RawURLEncoding.EncodeToString(k.pub),
		"notBefore": from.Format(time.RFC3339), "notAfter": to.Format(time.RFC3339)}
}

func writeJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "keyset.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNewRootMakesAnEncryptedKeyThatOnlyThePassphraseOpens(t *testing.T) {
	offline(t)
	dir, pub := makeRoot(t)
	keyPath := filepath.Join(dir, rootKeyFile)

	for name, want := range map[string]os.FileMode{rootKeyFile: 0o600, rootPubFile: 0o644} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil || st.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v (%v)", name, st.Mode().Perm(), want, err)
		}
	}
	data, _ := os.ReadFile(keyPath)
	if _, err := ssh.ParseRawPrivateKey(data); err == nil {
		t.Fatal("root.key opens without a passphrase")
	}
	priv, err := openRoot(keyPath, []byte(pass))
	if err != nil || !bytes.Equal(priv.Public().(ed25519.PublicKey), pub) {
		t.Fatalf("the passphrase does not open the key, or it is not the key in root.pub: %v", err)
	}
	if _, err := openRoot(keyPath, []byte(pass+"x")); !errors.Is(err, errWrongPassphrase) {
		t.Errorf("a wrong passphrase: %v, want errWrongPassphrase", err)
	}

	// The private key appears nowhere in clear: not in either file, not in any output.
	r := runTool(pass+"\n", "check-root", "-root", keyPath, "-pub", filepath.Join(dir, rootPubFile))
	if r.code != exitOK || !strings.Contains(r.out, trust.KeyID(pub)) {
		t.Fatalf("check-root: exit %d\n%s%s", r.code, r.out, r.errOut)
	}
	pubFile, _ := os.ReadFile(filepath.Join(dir, rootPubFile))
	seed := priv.Seed()
	for _, form := range []string{base64.StdEncoding.EncodeToString(seed), base64.RawURLEncoding.EncodeToString(seed), hex.EncodeToString(seed),
		base64.StdEncoding.EncodeToString(priv), base64.RawURLEncoding.EncodeToString(priv), hex.EncodeToString(priv)} {
		for where, text := range map[string]string{"root.key": string(data), "root.pub": string(pubFile), "check-root output": r.out + r.errOut} {
			if strings.Contains(text, form) {
				t.Errorf("the private key appears in clear in %s", where)
			}
		}
	}
	if strings.Contains(r.out+r.errOut, pass) {
		t.Error("the passphrase appears in the output")
	}

	// A root key is never replaced.
	before, _ := os.ReadFile(keyPath)
	r = runTool(pass+"\n", "new-root", "-out", dir)
	after, _ := os.ReadFile(keyPath)
	if r.code != exitRefused || !bytes.Equal(before, after) {
		t.Errorf("new-root over an existing root: exit %d, file changed %v", r.code, !bytes.Equal(before, after))
	}
}

func TestNewRootRefusesAShortPassphraseAndANetworkedComputer(t *testing.T) {
	offline(t)
	dir := filepath.Join(t.TempDir(), "root")
	r := runTool("too short passphrase\n"[:15]+"\n", "new-root", "-out", dir)
	if r.code != exitRefused || !strings.Contains(r.errOut, "at least 20") {
		t.Errorf("short passphrase: exit %d %s", r.code, r.errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, rootKeyFile)); err == nil {
		t.Error("a key was written although the passphrase was refused")
	}
	r = runTool("", "new-root", "-out", dir)
	if r.code != exitError {
		t.Errorf("no passphrase: exit %d", r.code)
	}

	networkUp = func() ([]string, error) { return []string{"en0 192.0.2.7"}, nil }
	r = runTool(pass+"\n", "new-root", "-out", dir)
	if r.code != exitRefused || !strings.Contains(r.errOut, "en0 192.0.2.7") {
		t.Errorf("online: exit %d %s", r.code, r.errOut)
	}
	for _, args := range [][]string{{"check-root", "-root", "x"}, {"sign-keyset", "-root", "x", "-in", "y", "-out", "z"}} {
		if r := runTool(pass+"\n", args...); r.code != exitRefused {
			t.Errorf("%s while online: exit %d", args[0], r.code)
		}
	}
	// If the interfaces cannot be listed, the computer is not known to be offline: refuse.
	networkUp = func() ([]string, error) { return nil, errors.New("permission denied") }
	for _, allow := range []bool{false, true} {
		args := []string{"new-root", "-out", dir}
		if allow {
			args = append(args, "-allow-online")
		}
		r = runTool(pass+"\n", args...)
		if _, err := os.Stat(filepath.Join(dir, rootKeyFile)); r.code != exitRefused || err == nil {
			t.Errorf("interfaces unknown (allow-online %v): exit %d, key written %v", allow, r.code, err == nil)
		}
	}

	networkUp = func() ([]string, error) { return []string{"en0 192.0.2.7"}, nil }
	r = runTool(pass+"\n", "new-root", "-out", dir, "-allow-online")
	if r.code != exitOK || !strings.Contains(r.errOut, "warning") {
		t.Errorf("-allow-online: exit %d %s", r.code, r.errOut)
	}
}

func TestCheckRootRefusesAnotherRootAndAnUnencryptedKey(t *testing.T) {
	offline(t)
	dir, _ := makeRoot(t)
	other, _ := makeRoot(t)
	r := runTool(pass+"\n", "check-root", "-root", filepath.Join(dir, rootKeyFile), "-pub", filepath.Join(other, rootPubFile))
	if r.code != exitRefused {
		t.Errorf("another root's root.pub: exit %d", r.code)
	}
	r = runTool("not the passphrase at all\n", "check-root", "-root", filepath.Join(dir, rootKeyFile))
	if r.code != exitRefused || !strings.Contains(r.errOut, "does not open") {
		t.Errorf("wrong passphrase: exit %d %s", r.code, r.errOut)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(priv, "")
	plain := filepath.Join(t.TempDir(), "plain.key")
	os.WriteFile(plain, pem.EncodeToMemory(block), 0o600)
	r = runTool(pass+"\n", "check-root", "-root", plain)
	if r.code != exitRefused || !strings.Contains(r.errOut, "not encrypted") {
		t.Errorf("unencrypted key: exit %d %s", r.code, r.errOut)
	}
}

func TestSignKeySetMakesAKeySetTheEngineAccepts(t *testing.T) {
	offline(t)
	dir, root := makeRoot(t)
	k := newOnlineKey(t)
	in := writeJSON(t, map[string]any{"version": 1, "keys": []any{k.entry("device-config", now.Add(-time.Hour), now.Add(89*24*time.Hour))}})
	out := filepath.Join(t.TempDir(), "keyset.jws")
	r := runTool(pass+"\n", "sign-keyset", "-root", filepath.Join(dir, rootKeyFile), "-in", in, "-out", out)
	if r.code != exitOK {
		t.Fatalf("sign-keyset: exit %d\n%s%s", r.code, r.out, r.errOut)
	}
	text, _ := os.ReadFile(out)
	ks, err := trust.VerifyKeySet(strings.TrimSpace(string(text)), []ed25519.PublicKey{root})
	if err != nil {
		t.Fatalf("the engine refuses the key set: %v", err)
	}
	if ks.Version != 1 || !ks.IssuedAt.Equal(now) || ks.RootID != trust.KeyID(root) {
		t.Errorf("key set: version %d, issued %v, root %s", ks.Version, ks.IssuedAt, ks.RootID)
	}
	if got, err := ks.Find(k.kid, trust.PurposeDeviceConfig, now); err != nil || !bytes.Equal(got.PublicKey, k.pub) {
		t.Errorf("the online key is not usable for device configurations: %v", err)
	}
	if st, _ := os.Stat(out); st.Mode().Perm() != 0o644 {
		t.Errorf("key set mode %v", st.Mode().Perm())
	}
	if !strings.Contains(r.out, "valid now") {
		t.Errorf("the summary before signing is missing:\n%s", r.out)
	}

	// Never replaced, and a wrong passphrase signs nothing.
	r = runTool(pass+"\n", "sign-keyset", "-root", filepath.Join(dir, rootKeyFile), "-in", in, "-out", out)
	if r.code != exitRefused {
		t.Errorf("existing output: exit %d", r.code)
	}
	out2 := filepath.Join(t.TempDir(), "other.jws")
	r = runTool("not the passphrase at all\n", "sign-keyset", "-root", filepath.Join(dir, rootKeyFile), "-in", in, "-out", out2)
	if _, err := os.Stat(out2); r.code != exitRefused || err == nil {
		t.Errorf("wrong passphrase: exit %d, file written %v", r.code, err == nil)
	}
}

func TestSignKeySetRefusesBadInputBeforeAskingForThePassphrase(t *testing.T) {
	offline(t)
	dir, _ := makeRoot(t)
	a, b := newOnlineKey(t), newOnlineKey(t)
	from, to := now.Add(-time.Hour), now.Add(80*24*time.Hour)
	good := a.entry("device-config", from, to)
	with := func(change func(map[string]any)) map[string]any {
		e := map[string]any{}
		for k, v := range good {
			e[k] = v
		}
		change(e)
		return e
	}
	many := []any{}
	for i := 0; i < trust.MaxKeys+1; i++ {
		many = append(many, newOnlineKey(t).entry("device-config", from, to))
	}
	cases := map[string]struct {
		input any
		says  string
	}{
		"public key copied wrongly": {map[string]any{"version": 1, "keys": []any{with(func(e map[string]any) { e["kid"] = b.kid })}}, "copied wrongly"},
		"key ID missing":            {map[string]any{"version": 1, "keys": []any{with(func(e map[string]any) { delete(e, "kid") })}}, "does not match"},
		"longer than 90 days":       {map[string]any{"version": 1, "keys": []any{a.entry("device-config", from, from.Add(91*24*time.Hour))}}, "at most 90 days"},
		"already expired":           {map[string]any{"version": 1, "keys": []any{a.entry("device-config", now.Add(-48*time.Hour), now.Add(-time.Hour))}}, "leave expired keys out"},
		"fractions of a second":     {map[string]any{"version": 1, "keys": []any{with(func(e map[string]any) { e["notAfter"] = to.Add(time.Millisecond).Format(time.RFC3339Nano) })}}, "to the second"},
		"ends before it starts":     {map[string]any{"version": 1, "keys": []any{a.entry("device-config", to, from)}}, "must be after"},
		"listed twice":              {map[string]any{"version": 1, "keys": []any{good, good}}, "listed twice"},
		"no device-config key":      {map[string]any{"version": 1, "keys": []any{a.entry("local-server", from, to)}}, "no key is for"},
		"bad purpose":               {map[string]any{"version": 1, "keys": []any{a.entry("Device Config", from, to)}}, "purpose"},
		"no version":                {map[string]any{"version": 0, "keys": []any{good}}, "version must be"},
		"too many keys":             {map[string]any{"version": 1, "keys": many}, "1 to 16"},
		"no keys":                   {map[string]any{"version": 1, "keys": []any{}}, "1 to 16"},
		"unknown field":             {map[string]any{"version": 1, "issuedAt": "2027-01-01T00:00:00Z", "keys": []any{good}}, "expected form"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "keyset.jws")
			// No passphrase on standard input: a refusal must come before it is asked for.
			r := runTool("", "sign-keyset", "-root", filepath.Join(dir, rootKeyFile), "-in", writeJSON(t, c.input), "-out", out)
			if r.code != exitRefused || !strings.Contains(r.errOut, c.says) {
				t.Errorf("exit %d, want %d mentioning %q:\n%s", r.code, exitRefused, c.says, r.errOut)
			}
			if _, err := os.Stat(out); err == nil {
				t.Error("a key set was written")
			}
		})
	}
}

func TestRotationAndWithdrawalWithPrevious(t *testing.T) {
	offline(t)
	dir, root := makeRoot(t)
	keyPath := filepath.Join(dir, rootKeyFile)
	old, next := newOnlineKey(t), newOnlineKey(t)
	tmp := t.TempDir()
	sign := func(name string, in any, previous string) result {
		args := []string{"sign-keyset", "-root", keyPath, "-in", writeJSON(t, in), "-out", filepath.Join(tmp, name)}
		if previous != "" {
			args = append(args, "-previous", filepath.Join(tmp, previous))
		}
		return runTool(pass+"\n", args...)
	}
	v1 := map[string]any{"version": 1, "keys": []any{old.entry("device-config", now.Add(-time.Hour), now.Add(60*24*time.Hour))}}
	if r := sign("v1.jws", v1, ""); r.code != exitOK {
		t.Fatalf("v1: %s", r.errOut)
	}

	// The next version starts from show-keyset -as-input.
	r := runTool("", "show-keyset", "-pub", filepath.Join(dir, rootPubFile), "-as-input", filepath.Join(tmp, "v1.jws"))
	if r.code != exitOK {
		t.Fatalf("show-keyset -as-input: %s", r.errOut)
	}
	var v2 map[string]any
	if err := json.Unmarshal([]byte(r.out), &v2); err != nil {
		t.Fatalf("-as-input is not JSON: %v\n%s", err, r.out)
	}
	v2["version"] = 2
	v2["keys"] = append(v2["keys"].([]any), next.entry("device-config", now.Add(50*24*time.Hour), now.Add(140*24*time.Hour)))
	r = sign("v2.jws", v2, "v1.jws")
	if r.code != exitOK || !strings.Contains(r.out, "+ added   "+next.kid) || !strings.Contains(r.out, "starts in 50 days") {
		t.Fatalf("v2 (rotation): exit %d\n%s%s", r.code, r.out, r.errOut)
	}

	// The old key is stolen: v3 withdraws it.
	v3 := map[string]any{"version": 3, "keys": []any{next.entry("device-config", now.Add(50*24*time.Hour), now.Add(140*24*time.Hour))}}
	r = sign("v3.jws", v3, "v2.jws")
	if r.code != exitOK || !strings.Contains(r.out, "- removed "+old.kid) {
		t.Fatalf("v3 (withdrawal): exit %d\n%s%s", r.code, r.out, r.errOut)
	}
	read := func(name string) trust.KeySet {
		b, _ := os.ReadFile(filepath.Join(tmp, name))
		ks, err := trust.VerifyKeySet(strings.TrimSpace(string(b)), []ed25519.PublicKey{root})
		if err != nil {
			t.Fatal(err)
		}
		return ks
	}
	if err := trust.CheckNotOlder(read("v3.jws"), read("v2.jws")); err == nil {
		t.Error("a device holding v3 would accept v2 again, bringing back the stolen key")
	}

	// A version that is not higher, and a previous key set from another root, are refused.
	if r := sign("again.jws", map[string]any{"version": 3, "keys": v3["keys"]}, "v3.jws"); r.code != exitRefused || !strings.Contains(r.errOut, "not higher") {
		t.Errorf("same version: exit %d %s", r.code, r.errOut)
	}
	otherDir, _ := makeRoot(t)
	otherOut := filepath.Join(tmp, "other-v1.jws")
	runTool(pass+"\n", "sign-keyset", "-root", filepath.Join(otherDir, rootKeyFile), "-in", writeJSON(t, v1), "-out", otherOut)
	if r := sign("v4.jws", map[string]any{"version": 4, "keys": v3["keys"]}, "other-v1.jws"); r.code != exitRefused || !strings.Contains(r.errOut, "does not verify") {
		t.Errorf("previous from another root: exit %d %s", r.code, r.errOut)
	}
}

func TestShowKeySetRefusesAnotherRootAndAChangedKeySet(t *testing.T) {
	offline(t)
	dir, _ := makeRoot(t)
	other, _ := makeRoot(t)
	k := newOnlineKey(t)
	out := filepath.Join(t.TempDir(), "keyset.jws")
	in := writeJSON(t, map[string]any{"version": 7, "keys": []any{k.entry("device-config", now.Add(-time.Hour), now.Add(24*time.Hour))}})
	if r := runTool(pass+"\n", "sign-keyset", "-root", filepath.Join(dir, rootKeyFile), "-in", in, "-out", out); r.code != exitOK {
		t.Fatal(r.errOut)
	}
	if r := runTool("", "show-keyset", "-pub", filepath.Join(dir, rootPubFile), out); r.code != exitOK || !strings.Contains(r.out, "version 7") {
		t.Errorf("show-keyset: exit %d %s%s", r.code, r.out, r.errOut)
	}
	if r := runTool("", "show-keyset", "-pub", filepath.Join(other, rootPubFile), out); r.code != exitRefused {
		t.Errorf("another root: exit %d", r.code)
	}
	b, _ := os.ReadFile(out)
	parts := strings.Split(strings.TrimSpace(string(b)), ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	changed := strings.Replace(string(payload), `"version":7`, `"version":8`, 1)
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(changed))
	tampered := filepath.Join(t.TempDir(), "tampered.jws")
	os.WriteFile(tampered, []byte(strings.Join(parts, ".")), 0o644)
	if r := runTool("", "show-keyset", "-pub", filepath.Join(dir, rootPubFile), tampered); r.code != exitRefused {
		t.Errorf("a changed key set: exit %d", r.code)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"nope"}, {"new-root"}, {"sign-keyset", "-root", "x"}, {"show-keyset", "-pub", "x"}} {
		if r := runTool("", args...); r.code != exitUsage {
			t.Errorf("%v: exit %d, want %d", args, r.code, exitUsage)
		}
	}
	if r := runTool("", "help"); r.code != exitOK || !strings.Contains(r.out, "sign-keyset") {
		t.Errorf("help: exit %d", r.code)
	}
	_ = fmt.Sprint
}

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"smartvpn/engine/internal/core/engine"
)

func runCLI(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestKeygenPrintsOnlyThePublicKey(t *testing.T) {
	keys := filepath.Join(t.TempDir(), "keys")
	code, out, errOut := runCLI("keygen", "-keys", keys)
	if code != exitOK {
		t.Fatalf("keygen exit %d: %s", code, errOut)
	}
	stored, err := os.ReadFile(filepath.Join(keys, "wireguard.key"))
	if err != nil {
		t.Fatal(err)
	}
	priv := strings.TrimSpace(string(stored))
	if strings.Contains(out+errOut, priv) {
		t.Fatal("keygen printed the private key")
	}
	pk, _ := wgtypes.ParseKey(priv)
	if !strings.Contains(out, pk.PublicKey().String()) {
		t.Fatalf("keygen did not print the public key: %q", out)
	}
	if code, _, _ := runCLI("keygen", "-keys", keys); code == exitOK {
		t.Fatal("second keygen replaced the key")
	}
	code, out, _ = runCLI("pubkey", "-keys", keys)
	if code != exitOK || strings.TrimSpace(out) != pk.PublicKey().String() || strings.Contains(out, priv) {
		t.Fatalf("pubkey = %d %q", code, out)
	}
}

// A refused configuration must stop before the device is opened. On this
// test machine opening the device would fail with "not supported", so the
// exit code shows which happened first.
func TestBadConfigIsRefusedBeforeTouchingTheDevice(t *testing.T) {
	keys := filepath.Join(t.TempDir(), "keys")
	if code, _, e := runCLI("keygen", "-keys", keys); code != exitOK {
		t.Fatal(e)
	}
	peer, _ := wgtypes.GeneratePrivateKey()
	cfg := writeConfig(t, `{
	  "interface": {"name": "svpn0", "address": "10.201.0.2/32"},
	  "peers": [{"name": "vm-a", "public_key": "`+peer.PublicKey().String()+`", "allowed_ips": ["0.0.0.0/0"]}]
	}`)
	for _, cmd := range []string{"validate", "apply"} {
		code, _, errOut := runCLI(cmd, "-config", cfg, "-keys", keys)
		if code != exitRefused || !strings.Contains(errOut, "all traffic") {
			t.Errorf("%s: exit %d, stderr %q", cmd, code, errOut)
		}
		if strings.Contains(errOut, "not supported yet; the engine currently runs on Linux") {
			t.Errorf("%s opened the device before refusing the configuration", cmd)
		}
	}
	unknown := writeConfig(t, `{"interface": {"name": "svpn0", "private_key": "x"}}`)
	if code, _, errOut := runCLI("validate", "-config", unknown, "-keys", keys); code != exitRefused || !strings.Contains(errOut, `unknown field "private_key"`) {
		t.Errorf("unknown field: exit %d, stderr %q", code, errOut)
	}
	if code, _, _ := runCLI("validate", "-config", filepath.Join(t.TempDir(), "missing.json")); code != exitError {
		t.Errorf("missing file: exit %d, want %d", code, exitError)
	}
	connector := writeConfig(t, `{
	  "interface": {"name": "svpn0", "address": "10.201.0.2/32"},
	  "roles": ["client", "connector"],
	  "peers": [{"name": "vm-a", "public_key": "`+peer.PublicKey().String()+`", "allowed_ips": ["10.201.0.1/32"]}]
	}`)
	if code, _, errOut := runCLI("apply", "-config", connector, "-keys", keys); code != exitRefused || !strings.Contains(errOut, `"connector" cannot be switched on`) {
		t.Errorf("connector role: exit %d, stderr %q", code, errOut)
	}
}

func TestApplyReportOnRefusalSaysNothingChanged(t *testing.T) {
	var b bytes.Buffer
	reportApply(&b, engine.Plan{}, &engine.RefusedError{Problems: []string{"x"}})
	if b.Len() != 0 {
		t.Fatalf("a refusal printed %q; it must not claim the system matches", b.String())
	}
	b.Reset()
	reportApply(&b, engine.Plan{}, nil)
	if !strings.Contains(b.String(), "no changes") {
		t.Fatalf("empty successful plan printed %q", b.String())
	}
	b.Reset()
	reportApply(&b, engine.Plan{Interface: "svpn0", SetUp: true}, errors.New("boom"))
	if !strings.Contains(b.String(), "stopped by an error") || strings.Contains(b.String(), "verified") {
		t.Fatalf("failed apply printed %q", b.String())
	}
}

func TestUsage(t *testing.T) {
	if code, _, _ := runCLI(); code != exitUsage {
		t.Errorf("no command: exit %d", code)
	}
	if code, _, _ := runCLI("frobnicate"); code != exitUsage {
		t.Errorf("unknown command: exit %d", code)
	}
}

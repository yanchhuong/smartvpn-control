package secret

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// leaks returns the forms a key could take if it escaped.
func leaks(t *testing.T, k PrivateKey) []string {
	t.Helper()
	raw := k.ForDevice()
	h := hex.EncodeToString(raw[:])
	return []string{raw.String(), h, strings.ToUpper(h), string(raw[:]), fmt.Sprint(raw[:])}
}

func assertNoLeak(t *testing.T, where, out string, forms []string) {
	t.Helper()
	for _, f := range forms {
		if strings.Contains(out, f) {
			t.Fatalf("%s: output contains key material: %q", where, out)
		}
	}
}

func TestPrintingNeverShowsTheKey(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	forms := leaks(t, k)

	type exported struct{ Key PrivateKey }
	type hidden struct{ key PrivateKey } // fmt cannot call methods here
	type nested struct{ Inner hidden }

	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T", "%p", "%t", "%e", "%c", "%U", "%b", "%o"} {
		for name, v := range map[string]any{
			"value":    k,
			"pointer":  &k,
			"exported": exported{k},
			"hidden":   hidden{k},
			"&hidden":  &hidden{k},
			"nested":   nested{hidden{k}},
			"slice":    []PrivateKey{k},
			"map":      map[string]PrivateKey{"k": k},
		} {
			assertNoLeak(t, name+" "+verb, fmt.Sprintf(verb, v), forms)
		}
	}
	if got := fmt.Sprint(k); got != Redacted {
		t.Errorf("fmt.Sprint(key) = %q, want %q", got, Redacted)
	}
	if got := fmt.Sprintf("%+v", exported{k}); got != "{Key:"+Redacted+"}" {
		t.Errorf("exported field prints as %q", got)
	}
	assertNoLeak(t, "error", fmt.Errorf("failed with %v", k).Error(), forms)
}

func TestLoggingNeverShowsTheKey(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	forms := leaks(t, k)
	type hidden struct{ key PrivateKey }
	type exported struct{ Key PrivateKey }

	for name, h := range map[string]func(*bytes.Buffer) slog.Handler{
		"text": func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
		"json": func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
	} {
		var buf bytes.Buffer
		log := slog.New(h(&buf))
		// The attribute names say nothing about secrets, on purpose:
		// redaction must not depend on them.
		log.Info("event", "a", k, "b", &k, "c", exported{k}, "d", hidden{k}, slog.Any("e", []PrivateKey{k}))
		log.With("f", k).Warn("event", slog.Group("g", "h", k))
		assertNoLeak(t, name+" handler", buf.String(), forms)
		if !strings.Contains(buf.String(), Redacted) {
			t.Errorf("%s handler: expected %q in %q", name, Redacted, buf.String())
		}
	}
}

func TestEncodingIsRefused(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := json.Marshal(k); !errors.Is(err, ErrMarshal) {
		t.Errorf("json.Marshal(key) error = %v, want ErrMarshal", err)
	}
	if _, err := json.Marshal(struct{ K PrivateKey }{k}); !errors.Is(err, ErrMarshal) {
		t.Errorf("json.Marshal(struct) error = %v, want ErrMarshal", err)
	}
	if _, err := k.MarshalText(); !errors.Is(err, ErrMarshal) {
		t.Errorf("MarshalText error = %v", err)
	}
	if _, err := k.MarshalBinary(); !errors.Is(err, ErrMarshal) {
		t.Errorf("MarshalBinary error = %v", err)
	}
}

func TestWipeAndCopies(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PublicKey()
	c := k.ForDevice()
	c[0] ^= 0xff // changing the copy must not change the key
	if k.PublicKey() != pub {
		t.Fatal("ForDevice returned the key itself, not a copy")
	}
	k.Wipe()
	if !k.IsZero() || k.ForDevice() != nil {
		t.Fatal("key still usable after Wipe")
	}
}

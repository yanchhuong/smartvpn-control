package trust

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"smartvpn/engine/internal/core/trust/trusttest"
)

func roots(a *trusttest.Authority) []ed25519.PublicKey { return []ed25519.PublicKey{a.RootPublic()} }

func TestKeyIDMatchesTheDeviceKeyRule(t *testing.T) {
	a := trusttest.New(time.Now())
	if got, want := KeyID(a.RootPublic()), trusttest.KID(a.RootPublic()); got != want || len(got) != 43 {
		t.Fatalf("KeyID = %q, want %q", got, want)
	}
}

func TestVerifyKeySet(t *testing.T) {
	now := time.Now()
	a := trusttest.New(now)
	ks, err := VerifyKeySet(a.KeySet(), roots(a))
	if err != nil {
		t.Fatalf("good key set refused: %v", err)
	}
	if ks.Version != 1 || len(ks.Keys) != 1 || ks.Keys[0].ID != a.OnlineKID() || ks.RootID != trusttest.KID(a.RootPublic()) {
		t.Fatalf("key set = %+v", ks)
	}
	k, err := ks.Find(a.OnlineKID(), PurposeDeviceConfig, now)
	if err != nil || !k.PublicKey.Equal(a.Online.Public()) {
		t.Fatalf("Find = %v", err)
	}

	// A purpose this engine does not know is kept but never used.
	p := trusttest.KeySetPayload{Version: 2, IssuedAt: now, Keys: []trusttest.Key{a.Entry()}}
	later := trusttest.New(now)
	later.Purpose = "local-server-credential"
	p.Keys = append(p.Keys, later.Entry())
	ks, err = VerifyKeySet(a.SignKeySet(p), roots(a))
	if err != nil {
		t.Fatalf("a key set with a new purpose was refused: %v", err)
	}
	if _, err := ks.Find(later.OnlineKID(), PurposeDeviceConfig, now); err == nil || !strings.Contains(err.Error(), `"local-server-credential"`) {
		t.Fatalf("a key for another purpose was usable: %v", err)
	}
}

func TestVerifyKeySetRefuses(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	a := trusttest.New(now)
	stranger := trusttest.New(now)
	entry := a.Entry()
	payload := func(change func(*trusttest.KeySetPayload)) string {
		p := trusttest.KeySetPayload{Version: 3, IssuedAt: now, Keys: []trusttest.Key{entry}}
		change(&p)
		return a.SignKeySet(p)
	}
	for name, tc := range map[string]struct{ msg, want string }{
		"unknown root":  {stranger.KeySet(), "not a Smart Axus root key"},
		"as config":     {trusttest.Sign(a.Root, "svpn-config+jws", trusttest.KID(a.RootPublic()), []byte(`{}`)), `type "svpn-config+jws"`},
		"forged by kid": {trusttest.Sign(stranger.Root, "svpn-keyset+jws", trusttest.KID(a.RootPublic()), []byte(`{}`)), "signature does not match"},
		"version 0":     {payload(func(p *trusttest.KeySetPayload) { p.Version = 0 }), "no version"},
		"no issue time": {payload(func(p *trusttest.KeySetPayload) { p.IssuedAt = time.Time{} }), "no issue time"},
		"no keys":       {payload(func(p *trusttest.KeySetPayload) { p.Keys = nil }), "lists 0 keys"},
		"17 keys": {payload(func(p *trusttest.KeySetPayload) {
			for range 16 {
				p.Keys = append(p.Keys, trusttest.New(now).Entry())
			}
		}), "lists 17 keys"},
		"kid mismatch": {payload(func(p *trusttest.KeySetPayload) { p.Keys[0].Kid = stranger.OnlineKID() }), "does not match its public key"},
		"listed twice": {payload(func(p *trusttest.KeySetPayload) { p.Keys = append(p.Keys, p.Keys[0]) }), "listed twice"},
		"bad key":      {payload(func(p *trusttest.KeySetPayload) { p.Keys[0].PublicKey = "AAAA" }), "not a raw Ed25519 public key"},
		"bad purpose":  {payload(func(p *trusttest.KeySetPayload) { p.Keys[0].Purpose = "Device Config" }), "purpose"},
		"backwards": {payload(func(p *trusttest.KeySetPayload) {
			p.Keys[0].NotAfter = p.Keys[0].NotBefore.Add(-time.Second)
		}), "not after notBefore"},
		"91 days": {payload(func(p *trusttest.KeySetPayload) {
			p.Keys[0].NotAfter = p.Keys[0].NotBefore.Add(91 * 24 * time.Hour)
		}), "longer than the 90 days"},
		"no dates":      {payload(func(p *trusttest.KeySetPayload) { p.Keys[0].NotBefore = time.Time{} }), "required"},
		"unknown field": {a.SignKeySet(map[string]any{"version": 1, "issuedAt": now, "keys": []any{entry}, "extra": true}), "unknown field"},
		"version twice": {trusttest.Sign(a.Root, "svpn-keyset+jws", trusttest.KID(a.RootPublic()), []byte(`{"version":1,"version":9,"issuedAt":"2026-01-01T00:00:00Z","keys":[]}`)), "twice"},
	} {
		_, err := VerifyKeySet(tc.msg, roots(a))
		var re *RefusedError
		if !errors.As(err, &re) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want a refusal with %q", name, err, tc.want)
		}
	}
	if _, err := VerifyKeySet(a.KeySet(), nil); err == nil {
		t.Error("a key set was accepted with no root at all")
	}
}

func TestFindChecksPurposeAndDates(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	a := trusttest.New(now)
	a.NotBefore, a.NotAfter = now, now.Add(24*time.Hour)
	ks, err := VerifyKeySet(a.KeySet(), roots(a))
	if err != nil {
		t.Fatal(err)
	}
	kid := a.OnlineKID()
	for name, tc := range map[string]struct {
		kid, purpose string
		at           time.Time
		want         string // "" means usable
	}{
		"valid":                {kid, PurposeDeviceConfig, now.Add(time.Hour), ""},
		"slow clock tolerated": {kid, PurposeDeviceConfig, now.Add(-5 * time.Minute), ""},
		"not yet valid":        {kid, PurposeDeviceConfig, now.Add(-11 * time.Minute), "valid only from"},
		"fast clock tolerated": {kid, PurposeDeviceConfig, now.Add(24*time.Hour + 5*time.Minute), ""},
		"expired":              {kid, PurposeDeviceConfig, now.Add(24*time.Hour + 11*time.Minute), "expired"},
		"other purpose":        {kid, "local-server-credential", now, "not for"},
		"unknown key":          {"nope", PurposeDeviceConfig, now, "not in the key set"},
	} {
		_, err := ks.Find(tc.kid, tc.purpose, tc.at)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: refused: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: %v, want a refusal with %q", name, err, tc.want)
		}
	}
}

func TestCheckNotOlder(t *testing.T) {
	now := time.Now()
	a := trusttest.New(now)
	v1, _ := VerifyKeySet(a.KeySet(), roots(a))
	a.Version = 2
	v2, _ := VerifyKeySet(a.KeySet(), roots(a))
	a.NotAfter = a.NotAfter.Add(-time.Hour) // same version, other content
	v2b, _ := VerifyKeySet(a.KeySet(), roots(a))
	if err := CheckNotOlder(v1, v2); err != nil {
		t.Errorf("newer refused: %v", err)
	}
	if err := CheckNotOlder(v2, v2); err != nil {
		t.Errorf("the same key set refused: %v", err)
	}
	if err := CheckNotOlder(v2, v1); err == nil || !strings.Contains(err.Error(), "older") {
		t.Errorf("older accepted: %v", err)
	}
	if err := CheckNotOlder(v2, v2b); err == nil || !strings.Contains(err.Error(), "different") {
		t.Errorf("same version, other content accepted: %v", err)
	}
}

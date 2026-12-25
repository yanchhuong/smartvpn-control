package jws

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

var enc = base64.RawURLEncoding

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// handMade builds a message from a raw header, independently of Sign.
func handMade(priv ed25519.PrivateKey, header, payload string) string {
	input := enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString([]byte(payload))
	return input + "." + enc.EncodeToString(ed25519.Sign(priv, []byte(input)))
}

func TestSignParseVerify(t *testing.T) {
	pub, priv := newKey(t)
	msg, err := Sign("svpn-config+jws", "kid-1", []byte(`{"a":1}`), func(b []byte) ([]byte, error) { return ed25519.Sign(priv, b), nil })
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(msg, "svpn-config+jws")
	if err != nil {
		t.Fatal(err)
	}
	if m.Header.Kid != "kid-1" || string(m.Payload) != `{"a":1}` {
		t.Fatalf("parsed %+v %q", m.Header, m.Payload)
	}
	if err := m.Verify(pub); err != nil {
		t.Fatalf("good signature refused: %v", err)
	}
	// A message built by hand in the standard form is read the same way.
	hm := handMade(priv, `{"alg":"EdDSA","typ":"svpn-config+jws","kid":"kid-1"}`, `{"a":1}`)
	if m, err := Parse(hm, "svpn-config+jws"); err != nil || m.Verify(pub) != nil {
		t.Fatalf("hand-made message refused: %v", err)
	}
}

func TestParseAndVerifyRefuse(t *testing.T) {
	pub, priv := newKey(t)
	otherPub, _ := newKey(t)
	good := handMade(priv, `{"alg":"EdDSA","typ":"t","kid":"k"}`, `{}`)
	parts := strings.Split(good, ".")

	for name, tc := range map[string]struct{ msg, want string }{
		"two parts":         {parts[0] + "." + parts[1], "three"},
		"four parts":        {good + ".x", "three"},
		"empty signature":   {parts[0] + "." + parts[1] + ".", "three"},
		"padded header":     {parts[0] + "=." + parts[1] + "." + parts[2], "header is not base64url"},
		"standard base64":   {strings.ReplaceAll(parts[0], "-", "+") + "+." + parts[1] + "." + parts[2], "header is not base64url"},
		"alg none":          {handMade(priv, `{"alg":"none","typ":"t","kid":"k"}`, `{}`), `algorithm "none"`},
		"alg HS256":         {handMade(priv, `{"alg":"HS256","typ":"t","kid":"k"}`, `{}`), `algorithm "HS256"`},
		"other type":        {handMade(priv, `{"alg":"EdDSA","typ":"other","kid":"k"}`, `{}`), `type "other"`},
		"no type":           {handMade(priv, `{"alg":"EdDSA","kid":"k"}`, `{}`), `type ""`},
		"no kid":            {handMade(priv, `{"alg":"EdDSA","typ":"t"}`, `{}`), "key ID"},
		"crit":              {handMade(priv, `{"alg":"EdDSA","typ":"t","kid":"k","crit":["x"]}`, `{}`), "exactly alg, typ and kid"},
		"embedded key":      {handMade(priv, `{"alg":"EdDSA","typ":"t","kid":"k","jwk":{}}`, `{}`), "exactly alg, typ and kid"},
		"key URL":           {handMade(priv, `{"alg":"EdDSA","typ":"t","kid":"k","jku":"https://x"}`, `{}`), "exactly alg, typ and kid"},
		"alg twice":         {handMade(priv, `{"alg":"none","alg":"EdDSA","typ":"t","kid":"k"}`, `{}`), "appears twice"},
		"header not object": {handMade(priv, `"EdDSA"`, `{}`), "exactly alg, typ and kid"},
		"short signature":   {parts[0] + "." + parts[1] + "." + enc.EncodeToString([]byte("short")), "signature is 5 bytes"},
		"too large":         {strings.Repeat("a", MaxSize+1), "larger than"},
	} {
		_, err := Parse(tc.msg, "t")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error with %q", name, err, tc.want)
		}
	}

	// Signatures that do not match.
	tamperedPayload := parts[0] + "." + enc.EncodeToString([]byte(`{"a":2}`)) + "." + parts[2]
	tamperedHeader := enc.EncodeToString([]byte(`{"alg":"EdDSA","typ":"t","kid":"k2"}`)) + "." + parts[1] + "." + parts[2]
	for name, tc := range map[string]struct {
		msg string
		key ed25519.PublicKey
	}{
		"payload changed": {tamperedPayload, pub},
		"header changed":  {tamperedHeader, pub},
		"other key":       {good, otherPub},
		"no key":          {good, nil},
	} {
		m, err := Parse(tc.msg, "t")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := m.Verify(tc.key); err == nil {
			t.Errorf("%s: signature accepted", name)
		}
	}
	if err := (Message{}).Verify(pub); err == nil {
		t.Error("an empty message verified")
	}
}

func TestErrorsDoNotRepeatControlCharacters(t *testing.T) {
	_, priv := newKey(t)
	_, err := Parse(handMade(priv, `{"alg":"\u001b[2J","typ":"t","kid":"k"}`, `{}`), "t")
	if err == nil || strings.ContainsRune(err.Error(), 0x1b) {
		t.Fatalf("error = %q", err)
	}
}

func TestDecodeStrict(t *testing.T) {
	type inner struct {
		B int `json:"b"`
	}
	type v struct {
		A []inner `json:"a"`
	}
	var out v
	if err := DecodeStrict([]byte(` {"a":[{"b":1},{"b":2}]} `), &out); err != nil || len(out.A) != 2 {
		t.Fatalf("good JSON: %v %+v", err, out)
	}
	for name, tc := range map[string]struct{ in, want string }{
		"duplicate key":        {`{"a":[],"a":[]}`, "twice"},
		"nested duplicate":     {`{"a":[{"b":1,"b":2}]}`, "twice"},
		"unknown field":        {`{"a":[],"c":1}`, "unknown field"},
		"nested unknown field": {`{"a":[{"b":1,"x":1}]}`, "unknown field"},
		"trailing data":        {`{"a":[]} {}`, "after"},
		"not JSON":             {`{"a":`, "not valid JSON"},
		"too deep":             {strings.Repeat("[", 40) + strings.Repeat("]", 40), "nested more than"},
	} {
		var out v
		err := DecodeStrict([]byte(tc.in), &out)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error with %q", name, err, tc.want)
		}
	}
}

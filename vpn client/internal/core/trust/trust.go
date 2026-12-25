// Package trust decides which of Smart Axus Cloud's signing keys this engine
// believes (D-SVPN-019).
//
// Trust starts from a root public key built into the engine at build time; it
// is never learned from the network. The offline root signs one thing: the
// key set, a versioned list of Cloud's online signing keys, each with a
// purpose and a validity period. Cloud signs each device configuration with
// one of those online keys. The engine keeps the newest key set it has
// verified and never goes back to an older version.
//
// The wire format is in docs/design/cloud-api-slice-3.md; the engine's checks
// are in docs/design/client-slice-4.md.
package trust

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"smartvpn/engine/internal/core/jws"
)

// Message types (the JWS "typ") and key purposes.
const (
	TypeKeySet = "svpn-keyset+jws"
	TypeConfig = "svpn-config+jws"

	// PurposeDeviceConfig is the purpose of keys that sign device configurations.
	PurposeDeviceConfig = "device-config"
)

// Limits of a key set.
const (
	MaxKeys    = 16
	MaxKeySpan = 90 * 24 * time.Hour // an online key lives at most 90 days
	// ClockSkew is how far this device's clock may be from Cloud's when
	// checking dates.
	ClockSkew = 10 * time.Minute
)

var b64url = base64.RawURLEncoding.Strict()

// KeyID is the ID of an Ed25519 public key: Base64url without padding of the
// SHA-256 of the raw key (43 characters). Device identity keys use the same
// rule.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ParsePublicKey reads a raw Ed25519 public key written as Base64url without
// padding (43 characters).
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := b64url.DecodeString(s)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("not a raw Ed25519 public key in base64url without padding (43 characters)")
	}
	return ed25519.PublicKey(raw), nil
}

// ErrNoRoot means this build has no root key, so nothing Cloud signs can be
// checked, and nothing Cloud sends is applied.
var ErrNoRoot = errors.New("this engine build has no Smart Axus root key, so it cannot check configurations from Smart Axus Cloud; " +
	"a development build needs one at build time (-ldflags \"-X smartvpn/engine/internal/core/trust.devRootKey=...\"), and release builds get theirs from the root key ceremony")

// Roots returns the root public keys built into this engine.
func Roots() ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for _, s := range builtInRootKeys() {
		k, err := ParsePublicKey(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("this engine build's root key is malformed: %w", err)
		}
		out = append(out, k)
	}
	if len(out) == 0 {
		return nil, ErrNoRoot
	}
	return out, nil
}

// RefusedError lists why a signed message from Cloud was not accepted.
type RefusedError struct{ Problems []string }

func (e *RefusedError) Error() string {
	return "refused:\n  - " + strings.Join(e.Problems, "\n  - ")
}

func refused(format string, a ...any) *RefusedError {
	return &RefusedError{Problems: []string{fmt.Sprintf(format, a...)}}
}

// SigningKey is one of Cloud's online keys, as listed in a verified key set.
type SigningKey struct {
	ID        string
	Purpose   string
	PublicKey ed25519.PublicKey
	NotBefore time.Time
	NotAfter  time.Time
}

// KeySet is a key set whose signature by a built-in root has been checked.
type KeySet struct {
	Version  int64
	IssuedAt time.Time
	Keys     []SigningKey
	RootID   string // ID of the root that signed it
	Raw      string // the compact JWS exactly as received
}

type keySetPayload struct {
	Version  int64        `json:"version"`
	IssuedAt time.Time    `json:"issuedAt"`
	Keys     []keyPayload `json:"keys"`
}

type keyPayload struct {
	Kid       string    `json:"kid"`
	Purpose   string    `json:"purpose"`
	PublicKey string    `json:"publicKey"`
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
}

var purposeText = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// ValidPurpose reports whether s is a well-formed key purpose: a lower-case
// letter, then up to 31 lower-case letters, digits or hyphens.
func ValidPurpose(s string) bool { return purposeText.MatchString(s) }

// EncodeKeySet writes the payload of a key set in the form VerifyKeySet and
// Smart Axus Cloud read. Times are written in UTC, to the second. It is used by
// the offline root tool (cmd/smartvpn-root); the engine only reads key sets.
func EncodeKeySet(version int64, issuedAt time.Time, keys []SigningKey) ([]byte, error) {
	p := keySetPayload{Version: version, IssuedAt: issuedAt.UTC().Truncate(time.Second)}
	for _, k := range keys {
		p.Keys = append(p.Keys, keyPayload{
			Kid:       KeyID(k.PublicKey),
			Purpose:   k.Purpose,
			PublicKey: base64.RawURLEncoding.EncodeToString(k.PublicKey),
			NotBefore: k.NotBefore.UTC().Truncate(time.Second),
			NotAfter:  k.NotAfter.UTC().Truncate(time.Second),
		})
	}
	return json.Marshal(p)
}

// VerifyKeySet checks a key set's signature against the built-in roots and
// its content. It does not look at the time: a key's dates are checked when
// the key is used (Find). Keys with a purpose this engine does not know are
// kept but never used, so later phases can add purposes.
func VerifyKeySet(compact string, roots []ed25519.PublicKey) (KeySet, error) {
	msg, err := jws.Parse(compact, TypeKeySet)
	if err != nil {
		return KeySet{}, refused("the key set: %v", err)
	}
	var root ed25519.PublicKey
	for _, r := range roots {
		if KeyID(r) == msg.Header.Kid {
			root = r
		}
	}
	if root == nil {
		return KeySet{}, refused("the key set is signed by key %s, which is not a Smart Axus root key built into this engine", msg.Header.Kid)
	}
	if err := msg.Verify(root); err != nil {
		return KeySet{}, refused("the key set: %v", err)
	}
	var p keySetPayload
	if err := jws.DecodeStrict(msg.Payload, &p); err != nil {
		return KeySet{}, refused("the key set's content is not in the expected form: %v", err)
	}

	var problems []string
	add := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }
	if p.Version < 1 {
		add("the key set has no version (it must be 1 or more)")
	}
	if p.IssuedAt.IsZero() {
		add("the key set has no issue time")
	}
	if len(p.Keys) == 0 || len(p.Keys) > MaxKeys {
		add("the key set lists %d keys; it must list 1 to %d", len(p.Keys), MaxKeys)
	}
	ks := KeySet{Version: p.Version, IssuedAt: p.IssuedAt, RootID: msg.Header.Kid, Raw: compact}
	seen := map[string]bool{}
	for i, k := range p.Keys {
		where := fmt.Sprintf("key set entry %d", i+1)
		pub, err := ParsePublicKey(k.PublicKey)
		switch {
		case err != nil:
			add("%s: the public key is %v", where, err)
		case k.Kid != KeyID(pub):
			add("%s: its kid does not match its public key", where)
		case seen[k.Kid]:
			add("%s: key %s is listed twice", where, k.Kid)
		}
		seen[k.Kid] = true
		if !purposeText.MatchString(k.Purpose) {
			add("%s: the purpose is missing or not valid", where)
		}
		switch {
		case k.NotBefore.IsZero() || k.NotAfter.IsZero():
			add("%s: notBefore and notAfter are required", where)
		case !k.NotAfter.After(k.NotBefore):
			add("%s: notAfter is not after notBefore", where)
		case k.NotAfter.Sub(k.NotBefore) > MaxKeySpan:
			add("%s: it is valid for %s, longer than the %d days an online key may live", where, k.NotAfter.Sub(k.NotBefore).Round(time.Hour), int(MaxKeySpan.Hours()/24))
		}
		ks.Keys = append(ks.Keys, SigningKey{ID: k.Kid, Purpose: k.Purpose, PublicKey: pub, NotBefore: k.NotBefore, NotAfter: k.NotAfter})
	}
	if len(problems) > 0 {
		return KeySet{}, &RefusedError{Problems: problems}
	}
	return ks, nil
}

// CheckNotOlder refuses a key set older than the one this device holds, so
// a stolen online key that was removed from the key set cannot be brought
// back by replaying an old key set. Two different key sets with the same
// version are refused too: Cloud serves each version byte for byte.
func CheckNotOlder(held, got KeySet) error {
	switch {
	case got.Version < held.Version:
		return refused("the key set is version %d, older than version %d which this device already has; an old key set could bring back a withdrawn key, so it is refused", got.Version, held.Version)
	case got.Version == held.Version && got.Raw != held.Raw:
		return refused("the key set is version %d, like the one this device has, but its content is different", got.Version)
	}
	return nil
}

// Find returns the key that may check a message signed by kid for purpose at
// time now.
func (ks KeySet) Find(kid, purpose string, now time.Time) (SigningKey, error) {
	for _, k := range ks.Keys {
		if k.ID != kid {
			continue
		}
		switch {
		case k.Purpose != purpose:
			return SigningKey{}, refused("key %s is for %q, not for %q", kid, k.Purpose, purpose)
		case now.Add(ClockSkew).Before(k.NotBefore):
			return SigningKey{}, refused("key %s is valid only from %s; if this device's clock is wrong, correct it", kid, k.NotBefore.UTC().Format(time.RFC3339))
		case !now.Add(-ClockSkew).Before(k.NotAfter):
			return SigningKey{}, refused("key %s expired at %s", kid, k.NotAfter.UTC().Format(time.RFC3339))
		}
		return k, nil
	}
	return SigningKey{}, refused("it is signed by key %s, which is not in the key set (version %d)", kid, ks.Version)
}

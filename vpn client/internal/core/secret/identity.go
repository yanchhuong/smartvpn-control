package secret

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
)

// IdentityKey is the device's Ed25519 identity private key (D-SVPN-016). The
// device signs its enrollment request and every later request to Smart Axus
// Cloud with it. Only its public key is ever sent anywhere.
//
// Like PrivateKey, it is reachable only through a closure, so printing,
// logging or encoding it never shows key material.
type IdentityKey struct {
	ref func() *[ed25519.SeedSize]byte
}

func holdIdentity(seed *[ed25519.SeedSize]byte) IdentityKey {
	return IdentityKey{ref: func() *[ed25519.SeedSize]byte { return seed }}
}

// GenerateIdentity creates a new random identity key.
func GenerateIdentity() (IdentityKey, error) {
	seed := new([ed25519.SeedSize]byte)
	if _, err := rand.Read(seed[:]); err != nil {
		return IdentityKey{}, fmt.Errorf("generate identity key: %w", err)
	}
	return holdIdentity(seed), nil
}

// decodeIdentity reads a base64 seed (RFC 8032's 32-byte private key).
func decodeIdentity(b64 []byte) (IdentityKey, error) {
	invalid := errors.New("secret: identity key file is not a valid identity key")
	if len(b64) != base64.StdEncoding.EncodedLen(ed25519.SeedSize) {
		return IdentityKey{}, invalid
	}
	var buf [ed25519.SeedSize + 2]byte
	defer clear(buf[:])
	n, err := base64.StdEncoding.Decode(buf[:], b64)
	if err != nil || n != ed25519.SeedSize {
		return IdentityKey{}, invalid
	}
	seed := new([ed25519.SeedSize]byte)
	copy(seed[:], buf[:ed25519.SeedSize])
	if *seed == ([ed25519.SeedSize]byte{}) {
		return IdentityKey{}, invalid
	}
	return holdIdentity(seed), nil
}

// encode returns the seed in base64 followed by a newline. The caller must
// clear the result after use.
func (k IdentityKey) encode() []byte {
	seed := k.ref()
	out := make([]byte, base64.StdEncoding.EncodedLen(ed25519.SeedSize)+1)
	base64.StdEncoding.Encode(out, seed[:])
	out[len(out)-1] = '\n'
	return out
}

// IsZero reports whether no usable key is held.
func (k IdentityKey) IsZero() bool {
	return k.ref == nil || *k.ref() == ([ed25519.SeedSize]byte{})
}

// PublicKey returns the matching public key, which is safe to share.
func (k IdentityKey) PublicKey() ed25519.PublicKey {
	if k.IsZero() {
		return nil
	}
	priv := ed25519.NewKeyFromSeed(k.ref()[:])
	defer clear(priv)
	return priv.Public().(ed25519.PublicKey) // a copy
}

// Sign returns the Ed25519 signature of message.
func (k IdentityKey) Sign(message []byte) ([]byte, error) {
	if k.IsZero() {
		return nil, errors.New("secret: no identity key")
	}
	priv := ed25519.NewKeyFromSeed(k.ref()[:])
	defer clear(priv)
	return ed25519.Sign(priv, message), nil
}

// Wipe overwrites the key in memory. The key, and every copy of this
// IdentityKey value, is unusable afterwards (best effort, as for PrivateKey).
func (k *IdentityKey) Wipe() {
	if k.ref != nil {
		clear(k.ref()[:])
		k.ref = nil
	}
}

func (IdentityKey) String() string                 { return Redacted }
func (IdentityKey) GoString() string               { return Redacted }
func (IdentityKey) Format(f fmt.State, _ rune)     { _, _ = io.WriteString(f, Redacted) }
func (IdentityKey) LogValue() slog.Value           { return slog.StringValue(Redacted) }
func (IdentityKey) MarshalJSON() ([]byte, error)   { return nil, ErrMarshal }
func (IdentityKey) MarshalText() ([]byte, error)   { return nil, ErrMarshal }
func (IdentityKey) MarshalBinary() ([]byte, error) { return nil, ErrMarshal }

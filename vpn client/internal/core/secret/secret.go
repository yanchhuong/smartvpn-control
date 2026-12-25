// Package secret holds the device's private keys, the WireGuard key
// (PrivateKey) and the Ed25519 identity key (IdentityKey), in types that never
// reveal them by accident: printing, logging or JSON-encoding one yields
// "[REDACTED]" or an error, never key material. Redaction does not depend on
// how a field or log attribute is named (see docs/smart-shield-reuse.md, gap 7).
package secret

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Redacted is what a PrivateKey prints as.
const Redacted = "[REDACTED]"

// ErrMarshal is returned when something tries to encode a PrivateKey.
var ErrMarshal = errors.New("secret: refusing to encode a private key")

// PrivateKey is a WireGuard private key.
//
// The key is reachable only through a closure. fmt and other reflection-based
// printers can call no methods on an unexported field, and on some paths (a
// wrong verb such as %s) they dereference pointers and print what they find.
// A pointer or array field would therefore leak the key; a func value prints
// only as an address, and the variables it captured are invisible.
type PrivateKey struct {
	ref func() *wgtypes.Key
}

func hold(k *wgtypes.Key) PrivateKey {
	return PrivateKey{ref: func() *wgtypes.Key { return k }}
}

// Generate creates a new random private key.
func Generate() (PrivateKey, error) {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return PrivateKey{}, fmt.Errorf("generate private key: %w", err)
	}
	return hold(&k), nil
}

// decode reads a base64 key (the format wg uses) without making a string copy.
func decode(b64 []byte) (PrivateKey, error) {
	invalid := errors.New("secret: private key file is not a valid WireGuard key")
	if len(b64) != base64.StdEncoding.EncodedLen(wgtypes.KeyLen) {
		return PrivateKey{}, invalid
	}
	var buf [wgtypes.KeyLen + 2]byte
	defer clear(buf[:])
	n, err := base64.StdEncoding.Decode(buf[:], b64)
	if err != nil || n != wgtypes.KeyLen {
		return PrivateKey{}, invalid
	}
	k := new(wgtypes.Key)
	copy(k[:], buf[:wgtypes.KeyLen])
	if *k == (wgtypes.Key{}) {
		return PrivateKey{}, invalid
	}
	return hold(k), nil
}

// encode returns the key in base64 followed by a newline. The caller must
// clear the result after use.
func (p PrivateKey) encode() []byte {
	k := p.ref()
	out := make([]byte, base64.StdEncoding.EncodedLen(wgtypes.KeyLen)+1)
	base64.StdEncoding.Encode(out, k[:])
	out[len(out)-1] = '\n'
	return out
}

// IsZero reports whether no usable key is held.
func (p PrivateKey) IsZero() bool { return p.ref == nil || *p.ref() == (wgtypes.Key{}) }

// PublicKey returns the matching public key, which is safe to share.
func (p PrivateKey) PublicKey() wgtypes.Key {
	if p.IsZero() {
		return wgtypes.Key{}
	}
	return p.ref().PublicKey()
}

// ForDevice returns a copy of the raw key for handing to the WireGuard
// driver, which needs it. Clear the copy straight after use, and never keep,
// log or send it anywhere else.
func (p PrivateKey) ForDevice() *wgtypes.Key {
	if p.IsZero() {
		return nil
	}
	k := *p.ref()
	return &k
}

// Wipe overwrites the key in memory. The key, and every copy of this
// PrivateKey value, is unusable afterwards. (Go may still hold copies it made
// itself, for example while growing a stack; wiping is best effort.)
func (p *PrivateKey) Wipe() {
	if p.ref != nil {
		clear(p.ref()[:])
		p.ref = nil
	}
}

func (PrivateKey) String() string                 { return Redacted }
func (PrivateKey) GoString() string               { return Redacted }
func (PrivateKey) Format(f fmt.State, _ rune)     { _, _ = io.WriteString(f, Redacted) }
func (PrivateKey) LogValue() slog.Value           { return slog.StringValue(Redacted) }
func (PrivateKey) MarshalJSON() ([]byte, error)   { return nil, ErrMarshal }
func (PrivateKey) MarshalText() ([]byte, error)   { return nil, ErrMarshal }
func (PrivateKey) MarshalBinary() ([]byte, error) { return nil, ErrMarshal }

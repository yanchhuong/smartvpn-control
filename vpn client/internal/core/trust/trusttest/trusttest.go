// Package trusttest plays Smart Axus's signing authority in tests: an offline
// root key and one online key, a key set signed by the root, and payloads
// signed by the online key.
//
// It builds its messages with its own code and does not call package jws, so
// a mistake in the engine's signature checking is not repeated here. It is
// imported by tests only.
package trusttest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"time"
)

var b64 = base64.RawURLEncoding

// KID is a key's ID: base64url, without padding, of the SHA-256 of the raw key.
func KID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return b64.EncodeToString(sum[:])
}

// Sign makes a compact JWS with the header {"alg":"EdDSA","typ":typ,"kid":kid}.
func Sign(priv ed25519.PrivateKey, typ, kid string, payload []byte) string {
	h, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": typ, "kid": kid})
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(payload)
	return input + "." + b64.EncodeToString(ed25519.Sign(priv, []byte(input)))
}

// Key is one key-set entry, written the way Cloud writes it.
type Key struct {
	Kid       string    `json:"kid"`
	Purpose   string    `json:"purpose"`
	PublicKey string    `json:"publicKey"`
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
}

// KeySetPayload is the content of a key set.
type KeySetPayload struct {
	Version  int64     `json:"version"`
	IssuedAt time.Time `json:"issuedAt"`
	Keys     []Key     `json:"keys"`
}

// Authority holds a root and an online key, both made fresh.
type Authority struct {
	Root   ed25519.PrivateKey
	Online ed25519.PrivateKey
	// The online key's entry in the key set; tests may change it.
	Purpose   string
	NotBefore time.Time
	NotAfter  time.Time
	Version   int64
}

// New makes an authority whose online key is valid from an hour before now
// for 89 days.
func New(now time.Time) *Authority {
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	_, online, _ := ed25519.GenerateKey(rand.Reader)
	return &Authority{Root: root, Online: online, Purpose: "device-config",
		NotBefore: now.Add(-time.Hour).UTC().Truncate(time.Second), NotAfter: now.Add(89 * 24 * time.Hour).UTC().Truncate(time.Second), Version: 1}
}

// RootPublic is the public key an engine would have built in.
func (a *Authority) RootPublic() ed25519.PublicKey { return a.Root.Public().(ed25519.PublicKey) }

// RootText is the root public key as the build variable takes it.
func (a *Authority) RootText() string { return b64.EncodeToString(a.RootPublic()) }

// OnlineKID is the online key's ID.
func (a *Authority) OnlineKID() string { return KID(a.Online.Public().(ed25519.PublicKey)) }

// Entry is the online key's key-set entry.
func (a *Authority) Entry() Key {
	pub := a.Online.Public().(ed25519.PublicKey)
	return Key{Kid: KID(pub), Purpose: a.Purpose, PublicKey: b64.EncodeToString(pub), NotBefore: a.NotBefore, NotAfter: a.NotAfter}
}

// KeySet is the key set listing the online key, signed by the root.
func (a *Authority) KeySet() string {
	return a.SignKeySet(KeySetPayload{Version: a.Version, IssuedAt: a.NotBefore, Keys: []Key{a.Entry()}})
}

// SignKeySet signs any key-set content with the root.
func (a *Authority) SignKeySet(p any) string {
	data, _ := json.Marshal(p)
	return Sign(a.Root, "svpn-keyset+jws", KID(a.RootPublic()), data)
}

// SignConfig signs any configuration content with the online key.
func (a *Authority) SignConfig(p any) string {
	data, _ := json.Marshal(p)
	return Sign(a.Online, "svpn-config+jws", a.OnlineKID(), data)
}

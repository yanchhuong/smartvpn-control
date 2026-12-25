package cloud

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
)

// The device token: a JWT the device makes and signs itself for one request
// (docs/design/cloud-api-slice-3.md §5). Cloud keeps no bearer secret for the
// device, so there is nothing that could be stolen from Cloud and replayed.
const (
	TokenType     = "svpn-device+jwt"
	TokenAudience = "smartvpn-device-api"
	// TokenLifetime is how long a token is valid. Cloud accepts at most 5
	// minutes; one request needs far less.
	TokenLifetime = 60 * time.Second
)

var b64url = base64.RawURLEncoding

// KeyID is the ID Cloud gives an identity key: Base64url, without padding, of
// the SHA-256 of the raw public key (43 characters).
func KeyID(identityPublicKey ed25519.PublicKey) string {
	sum := sha256.Sum256(identityPublicKey)
	return b64url.EncodeToString(sum[:])
}

type tokenHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

type tokenClaims struct {
	Sub string `json:"sub"`
	Aud string `json:"aud"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
	Jti string `json:"jti"`
	Htm string `json:"htm"`
	Htu string `json:"htu"`
}

// deviceToken signs a token valid for this method and path only, once.
func (c *Client) deviceToken(method, path string) (string, error) {
	if c.Signer == nil {
		return "", fmt.Errorf("cloud: no identity key to sign the request")
	}
	pub := c.Signer.PublicKey()
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("cloud: the identity key is not usable")
	}
	kid := KeyID(pub)
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", fmt.Errorf("cloud: make request ID: %w", err)
	}
	now := c.now().Unix()
	h, err := json.Marshal(tokenHeader{Alg: "EdDSA", Typ: TokenType, Kid: kid})
	if err != nil {
		return "", err
	}
	cl, err := json.Marshal(tokenClaims{
		Sub: kid, Aud: TokenAudience,
		Iat: now, Exp: now + int64(TokenLifetime/time.Second),
		Jti: b64url.EncodeToString(nonce[:]),
		Htm: method, Htu: path,
	})
	if err != nil {
		return "", err
	}
	input := b64url.EncodeToString(h) + "." + b64url.EncodeToString(cl)
	sig, err := c.Signer.Sign([]byte(input))
	if err != nil {
		return "", fmt.Errorf("cloud: sign the request: %w", err)
	}
	return input + "." + b64url.EncodeToString(sig), nil
}

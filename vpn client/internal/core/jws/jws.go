// Package jws reads and writes JSON Web Signatures in compact form, signed
// with Ed25519: algorithm EdDSA (RFC 7515, RFC 8037). It is the one signature
// format Smart Axus Cloud uses for its key set and for device configurations
// (D-SVPN-019). Nothing here is invented: it is the standard format, narrowed.
//
// Reading is deliberately narrow. The protected header must be exactly
// {"alg":"EdDSA","typ":...,"kid":...}. Any other header field, including
// crit, jku, jwk and x5u, is refused, so a message can never choose its own
// algorithm or carry its own key. The caller chooses the key to check with;
// the header's kid only says which one was used.
package jws

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Algorithm is the only signature algorithm accepted: Ed25519.
const Algorithm = "EdDSA"

// MaxSize is the largest compact message accepted.
const MaxSize = 1 << 20

var b64 = base64.RawURLEncoding.Strict()

// Header is the protected header of a message.
type Header struct {
	Typ string // what the payload is, such as "svpn-config+jws"
	Kid string // ID of the key that signed it
}

// Message is a parsed compact JWS whose signature has not been checked yet.
// Its payload must not be used before Verify succeeds.
type Message struct {
	Header       Header
	Payload      []byte
	signingInput string
	signature    []byte
}

// Error explains why a message is not acceptable. It never contains the
// message itself.
type Error struct{ Problem string }

func (e *Error) Error() string { return "signed message refused: " + e.Problem }

func refuse(format string, a ...any) error { return &Error{Problem: fmt.Sprintf(format, a...)} }

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// Parse splits a compact JWS and checks its form and header. wantTyp is the
// type the caller expects; a message of any other type is refused, so a
// signed key set can never be taken for a configuration or the reverse.
func Parse(compact, wantTyp string) (Message, error) {
	if len(compact) > MaxSize {
		return Message{}, refuse("it is larger than %d bytes", MaxSize)
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return Message{}, refuse("it is not a compact JWS (three non-empty parts separated by dots)")
	}
	hb, err := b64.DecodeString(parts[0])
	if err != nil {
		return Message{}, refuse("its header is not base64url without padding")
	}
	payload, err := b64.DecodeString(parts[1])
	if err != nil {
		return Message{}, refuse("its payload is not base64url without padding")
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return Message{}, refuse("its signature is not base64url without padding")
	}
	var h header
	if err := DecodeStrict(hb, &h); err != nil {
		return Message{}, refuse("its header is not exactly alg, typ and kid: %v", err)
	}
	switch {
	case h.Alg != Algorithm:
		return Message{}, refuse("algorithm %q is not %s", clip(h.Alg), Algorithm)
	case h.Typ != wantTyp:
		return Message{}, refuse("it is of type %q, not %q", clip(h.Typ), wantTyp)
	case h.Kid == "" || len(h.Kid) > 64:
		return Message{}, refuse("its key ID is missing or too long")
	case len(sig) != ed25519.SignatureSize:
		return Message{}, refuse("its signature is %d bytes, not %d", len(sig), ed25519.SignatureSize)
	}
	return Message{
		Header:       Header{Typ: h.Typ, Kid: h.Kid},
		Payload:      payload,
		signingInput: parts[0] + "." + parts[1],
		signature:    sig,
	}, nil
}

// Verify checks the signature with pub, over the exact bytes received.
func (m Message) Verify(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return refuse("no usable key to check the signature with")
	}
	if m.signingInput == "" || !ed25519.Verify(pub, []byte(m.signingInput), m.signature) {
		return refuse("the signature does not match key %s", clip(m.Header.Kid))
	}
	return nil
}

// Sign makes a compact JWS. sign receives the bytes to sign and returns an
// Ed25519 signature; the private key never passes through this package.
func Sign(typ, kid string, payload []byte, sign func([]byte) ([]byte, error)) (string, error) {
	h, err := json.Marshal(header{Alg: Algorithm, Typ: typ, Kid: kid})
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(payload)
	sig, err := sign([]byte(input))
	if err != nil {
		return "", err
	}
	if len(sig) != ed25519.SignatureSize {
		return "", errors.New("jws: the signer did not return an Ed25519 signature")
	}
	return input + "." + b64.EncodeToString(sig), nil
}

// maxDepth bounds how deeply JSON may nest. Signed payloads are shallow.
const maxDepth = 16

// DecodeStrict decodes one JSON value into v and refuses anything a lenient
// decoder would quietly accept: an object key given twice (two parsers could
// read different values), a field v does not have, or data after the value.
func DecodeStrict(data []byte, v any) error {
	if err := checkKeys(json.NewDecoder(bytes.NewReader(data)), 0); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected data after the JSON value")
	}
	return nil
}

// checkKeys walks one JSON value and refuses repeated object keys.
func checkKeys(dec *json.Decoder, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("JSON nested more than %d levels", maxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("not valid JSON: %w", err)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return fmt.Errorf("not valid JSON: %w", err)
			}
			k, _ := kt.(string)
			if seen[k] {
				return fmt.Errorf("the key %q appears twice", clip(k))
			}
			seen[k] = true
			if err := checkKeys(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := checkKeys(dec, depth+1); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil { // the closing } or ]
		return fmt.Errorf("not valid JSON: %w", err)
	}
	return nil
}

// clip keeps text from a message short and printable in error messages.
func clip(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '�' {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 64 {
		s = string(r[:64]) + "…"
	}
	return s
}

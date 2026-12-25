package cloud

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// ProofContext is the first line of the signed enrollment message, so the
// signature cannot be reused for anything else.
const ProofContext = "smartvpn-device-enroll-v1"

// codeAlphabet is the alphabet of enrollment codes: no look-alikes (I, L, O, 0, 1).
const codeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

const codeLength = 12

// ErrCodeFormat is returned for text that cannot be an enrollment code. It
// never contains the text itself.
var ErrCodeFormat = errors.New("that is not an enrollment code: it has 12 letters and digits, shown as XXXX-XXXX-XXXX")

// NormalizeCode returns the code as typed, without dashes and spaces and in
// upper case, exactly as Cloud normalizes it before checking the proof.
func NormalizeCode(typed string) (string, error) {
	if len(typed) > 64 {
		return "", ErrCodeFormat
	}
	var b strings.Builder
	for _, r := range typed {
		if r == '-' || r == ' ' {
			continue
		}
		up := strings.ToUpper(string(r))
		if len(up) != 1 || !strings.Contains(codeAlphabet, up) || b.Len() == codeLength {
			return "", ErrCodeFormat
		}
		b.WriteString(up)
	}
	if b.Len() != codeLength {
		return "", ErrCodeFormat
	}
	return b.String(), nil
}

var deviceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$`)

// ValidDeviceName reports whether Cloud accepts name for a device: 1 to 63
// characters, letters, digits, spaces, dots, dashes and underscores, starting
// with a letter or digit.
func ValidDeviceName(name string) bool { return deviceName.MatchString(name) }

// ProofMessage is the exact text a device signs to enroll: the lines joined by
// line feeds. None of the fields can contain a line feed.
func ProofMessage(normalizedCode, identityPublicKey, wireguardPublicKey, deviceName, timestamp string) []byte {
	return []byte(strings.Join([]string{ProofContext, normalizedCode, identityPublicKey, wireguardPublicKey, deviceName, timestamp}, "\n"))
}

// enrollRequest is everything a device sends to enroll. Public keys only:
// there is no field for a private key.
type enrollRequest struct {
	Code               string `json:"code"`
	DeviceName         string `json:"deviceName"`
	IdentityPublicKey  string `json:"identityPublicKey"`
	WireguardPublicKey string `json:"wireguardPublicKey"`
	Timestamp          string `json:"timestamp"`
	Proof              string `json:"proof"`
}

// String keeps the code out of any accidental print.
func (enrollRequest) String() string { return "enrollRequest[REDACTED]" }

// Enrolled is Cloud's answer to an accepted enrollment. KeySet is the signed
// key set (D-SVPN-019 point 4); a Cloud from before it was added sends none.
// It is not trusted here: AdoptKeySet checks it.
type Enrolled struct {
	DeviceID      string `json:"deviceId"`
	TenantID      string `json:"tenantId"`
	Status        string `json:"status"`
	IdentityKeyID string `json:"identityKeyId"`
	KeySet        string `json:"keySet"`
}

// Enroll asks Cloud to register this device in the tenant that created the
// code. On success the device is waiting for an administrator's approval.
func (c *Client) Enroll(ctx context.Context, code, name string, wireguard wgtypes.Key) (Enrolled, error) {
	normalized, err := NormalizeCode(code)
	if err != nil {
		return Enrolled{}, err
	}
	if !ValidDeviceName(name) {
		return Enrolled{}, errors.New("the device name must be 1 to 63 letters, digits, spaces, dots, dashes or underscores, starting with a letter or digit")
	}
	if c.Signer == nil || len(c.Signer.PublicKey()) != ed25519.PublicKeySize {
		return Enrolled{}, errors.New("cloud: no usable identity key")
	}
	if wireguard == (wgtypes.Key{}) {
		return Enrolled{}, errors.New("cloud: no WireGuard public key")
	}
	idPub := base64.StdEncoding.EncodeToString(c.Signer.PublicKey())
	wgPub := wireguard.String()
	timestamp := c.now().UTC().Truncate(time.Second).Format(time.RFC3339)
	sig, err := c.Signer.Sign(ProofMessage(normalized, idPub, wgPub, name, timestamp))
	if err != nil {
		return Enrolled{}, err
	}
	req := enrollRequest{
		Code: normalized, DeviceName: name,
		IdentityPublicKey: idPub, WireguardPublicKey: wgPub,
		Timestamp: timestamp, Proof: b64url.EncodeToString(sig),
	}
	var out Enrolled
	if err := c.call(ctx, http.MethodPost, "enroll", req, false, http.StatusCreated, &out); err != nil {
		return Enrolled{}, err
	}
	switch {
	case !validUUID(out.DeviceID) || !validUUID(out.TenantID):
		return Enrolled{}, &ProtocolError{Problem: "the enrollment answer has no valid device or tenant ID"}
	case out.Status != StatusPending:
		return Enrolled{}, &ProtocolError{Problem: "a new enrollment should be waiting for approval, not " + clean(out.Status)}
	case out.IdentityKeyID != KeyID(c.Signer.PublicKey()):
		return Enrolled{}, &ProtocolError{Problem: "Cloud registered a different identity key ID than this device's"}
	}
	return out, nil
}

var uuidText = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func validUUID(s string) bool { return uuidText.MatchString(s) }

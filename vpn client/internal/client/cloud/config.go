package cloud

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"smartvpn/engine/internal/core/jws"
	"smartvpn/engine/internal/core/trust"
	"smartvpn/engine/internal/roles"
)

// Device statuses as Cloud reports them. A rejected or revoked device does not
// get a status answer: Cloud refuses its signed requests (401) instead.
const (
	StatusPending  = "PENDING"
	StatusApproved = "APPROVED"
)

// DeviceStatus is Cloud's answer to GET /status.
type DeviceStatus struct {
	DeviceID string `json:"deviceId"`
	TenantID string `json:"tenantId"`
	Status   string `json:"status"`
}

// Status asks Cloud how this device's enrollment stands.
func (c *Client) Status(ctx context.Context) (DeviceStatus, error) {
	var out DeviceStatus
	if err := c.call(ctx, http.MethodGet, "status", nil, true, http.StatusOK, &out); err != nil {
		return DeviceStatus{}, err
	}
	if !validUUID(out.DeviceID) || !validUUID(out.TenantID) {
		return DeviceStatus{}, &ProtocolError{Problem: "the status answer has no valid device or tenant ID"}
	}
	if out.Status != StatusPending && out.Status != StatusApproved {
		return DeviceStatus{}, &ProtocolError{Problem: "unknown device status " + clean(out.Status)}
	}
	return out, nil
}

// ConfigAnswer is Cloud's answer to GET /config: two compact JWS messages.
// The key set is signed by a Smart Axus root key; the configuration by one of
// the online keys the key set lists (D-SVPN-019).
type ConfigAnswer struct {
	KeySet string `json:"keySet"`
	Config string `json:"config"`
}

// Config fetches this device's signed configuration. Nothing in the answer
// may be used before Verifier.Verify accepts it. A device that is not
// approved gets an *APIError with code device_not_approved.
func (c *Client) Config(ctx context.Context) (ConfigAnswer, error) {
	var out ConfigAnswer
	if err := c.call(ctx, http.MethodGet, "config", nil, true, http.StatusOK, &out); err != nil {
		return ConfigAnswer{}, err
	}
	if out.KeySet == "" || out.Config == "" {
		return ConfigAnswer{}, &ProtocolError{Problem: "the configuration answer does not have a signed key set and a signed configuration; is Cloud older than this engine?"}
	}
	return out, nil
}

// Config is the content of a signed device configuration (the payload of the
// configuration JWS). Public information only.
type Config struct {
	ConfigID  string    `json:"configId"`
	Version   int64     `json:"version"`
	DeviceID  string    `json:"deviceId"`
	TenantID  string    `json:"tenantId"`
	Name      string    `json:"name"`
	Roles     []string  `json:"roles"`
	IssuedAt  time.Time `json:"issuedAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	Address   string    `json:"address"` // this device's tunnel address, a /32 (D-SVPN-018)
	Peers     []Peer    `json:"peers"`
}

// Peer is another device this one may connect to.
type Peer struct {
	DeviceID           string   `json:"deviceId"`
	Name               string   `json:"name"`
	WireguardPublicKey string   `json:"wireguardPublicKey"`
	AllowedIPs         []string `json:"allowedIps"`
	Endpoint           *string  `json:"endpoint"` // nil: the peer only connects out
}

// Verified is a configuration whose signature, key set and content have all
// been checked for this device.
type Verified struct {
	Config   Config
	KeySet   trust.KeySet
	SignedBy string // ID of the online key that signed it
	Raw      string // the configuration JWS exactly as received
}

// Valid reports whether the configuration may still be used at now.
func (v Verified) Valid(now time.Time) bool { return now.Before(v.Config.ExpiresAt) }

// MaxPeers matches the engine's configuration limit (docs/design/go-engine-slice-2.md §10).
const MaxPeers = 256

// MaxConfigLifetime bounds how long one configuration may be used. Cloud
// issues them for 72 hours (D-SVPN-026, the offline limit), never past the
// signing key's end; this 7-day ceiling is a safety limit.
const MaxConfigLifetime = 7 * 24 * time.Hour

// Overlay addressing (D-SVPN-018): every tenant has one /16 inside
// 100.64.0.0/10. The first /24 of that /16 is kept for Smart VPN's own
// services, so no device has an address in it.
var overlay = netip.MustParsePrefix("100.64.0.0/10")

// RefusedConfigError lists why a configuration from Cloud was not accepted.
type RefusedConfigError struct{ Problems []string }

func (e *RefusedConfigError) Error() string {
	var b bytes.Buffer
	b.WriteString("the configuration from Smart Axus Cloud was refused; nothing was changed:")
	for _, p := range e.Problems {
		b.WriteString("\n  - ")
		b.WriteString(p)
	}
	return b.String()
}

// Held is what this device has verified before. Each part may be nil.
type Held struct {
	KeySet *trust.KeySet
	Config *Verified
}

// Verifier checks configurations for one device.
type Verifier struct {
	Roots      []ed25519.PublicKey // trust.Roots() outside tests
	Enrollment Enrollment
	WireGuard  wgtypes.Key // this device's WireGuard public key
	Held       Held
}

// Verify checks an answer from Cloud before anything uses it, and fails
// closed: any problem refuses the whole configuration. In order:
//
//  1. the key set is signed by a root built into this engine, and is not
//     older than the key set this device holds;
//  2. the configuration is signed by a key from that key set, meant for
//     device configurations and valid now;
//  3. the content is for this device and tenant, not older than the
//     configuration this device holds, not expired, and its addresses follow
//     the addressing plan (D-SVPN-018).
func (v Verifier) Verify(ans ConfigAnswer, now time.Time) (Verified, error) {
	return v.verify(ans, now, true)
}

// verify skips every time check when timed is false. That is used only to
// read back a stored configuration, to learn its version; a stored
// configuration is used again only after Verify.
func (v Verifier) verify(ans ConfigAnswer, now time.Time, timed bool) (Verified, error) {
	refuse := func(err error) (Verified, error) {
		if re, ok := err.(*trust.RefusedError); ok {
			return Verified{}, &RefusedConfigError{Problems: re.Problems}
		}
		return Verified{}, &RefusedConfigError{Problems: []string{err.Error()}}
	}
	ks, err := trust.VerifyKeySet(ans.KeySet, v.Roots)
	if err != nil {
		return refuse(err)
	}
	if v.Held.KeySet != nil {
		if err := trust.CheckNotOlder(*v.Held.KeySet, ks); err != nil {
			return refuse(err)
		}
	}
	msg, err := jws.Parse(ans.Config, trust.TypeConfig)
	if err != nil {
		return refuse(fmt.Errorf("the configuration: %w", err))
	}
	key, err := ks.Find(msg.Header.Kid, trust.PurposeDeviceConfig, now)
	if err != nil && !timed {
		if k, found := findAnyTime(ks, msg.Header.Kid); found {
			key, err = k, nil
		}
	}
	if err != nil {
		return refuse(fmt.Errorf("the configuration: %w", err))
	}
	if err := msg.Verify(key.PublicKey); err != nil {
		return refuse(fmt.Errorf("the configuration: %w", err))
	}
	var cfg Config
	if err := jws.DecodeStrict(msg.Payload, &cfg); err != nil {
		return refuse(fmt.Errorf("the configuration's content is not in the expected form: %w", err))
	}
	if problems := v.check(cfg, key, now, timed); len(problems) > 0 {
		return Verified{}, &RefusedConfigError{Problems: problems}
	}
	return Verified{Config: cfg, KeySet: ks, SignedBy: key.ID, Raw: ans.Config}, nil
}

// findAnyTime finds a device-configuration key without looking at its dates.
func findAnyTime(ks trust.KeySet, kid string) (trust.SigningKey, bool) {
	for _, k := range ks.Keys {
		if k.ID == kid && k.Purpose == trust.PurposeDeviceConfig {
			return k, true
		}
	}
	return trust.SigningKey{}, false
}

// check returns every problem with a configuration's content.
func (v Verifier) check(cfg Config, key trust.SigningKey, now time.Time, timed bool) []string {
	var problems []string
	add := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }
	e := v.Enrollment

	if cfg.DeviceID != e.DeviceID {
		add("it is for device %q, but this device is %s", clean(cfg.DeviceID), e.DeviceID)
	}
	if cfg.TenantID != e.TenantID {
		add("it is for tenant %q, but this device belongs to %s", clean(cfg.TenantID), e.TenantID)
	}
	if !validUUID(cfg.ConfigID) {
		add("it has no valid configuration ID")
	}
	if cfg.Version < 1 {
		add("it has no version (it must be 1 or more)")
	}
	if h := v.Held.Config; h != nil {
		switch {
		case cfg.Version < h.Config.Version:
			add("it is version %d, older than version %d which this device already has; an old configuration could bring back access that was taken away, so it is refused", cfg.Version, h.Config.Version)
		case cfg.Version == h.Config.Version && cfg.ConfigID != h.Config.ConfigID:
			add("it is version %d, like the configuration this device has, but has a different configuration ID", cfg.Version)
		}
	}
	if !ValidDeviceName(cfg.Name) {
		add("the device name %q is not valid", clean(cfg.Name))
	}
	if cfg.Roles == nil {
		add("it lists no roles")
	} else if _, rp := roles.Resolve(cfg.Roles); len(rp) > 0 {
		problems = append(problems, rp...)
	}

	// Times.
	switch {
	case cfg.IssuedAt.IsZero() || cfg.ExpiresAt.IsZero():
		add("it must have an issue time and an expiry time")
	case !cfg.ExpiresAt.After(cfg.IssuedAt):
		add("it expires (%s) before it was issued (%s)", stamp(cfg.ExpiresAt), stamp(cfg.IssuedAt))
	case cfg.ExpiresAt.Sub(cfg.IssuedAt) > MaxConfigLifetime:
		add("it is valid for %s; at most %s is accepted", cfg.ExpiresAt.Sub(cfg.IssuedAt).Round(time.Minute), MaxConfigLifetime)
	case cfg.ExpiresAt.After(key.NotAfter):
		add("it is valid until %s, after its signing key expires (%s)", stamp(cfg.ExpiresAt), stamp(key.NotAfter))
	case timed && cfg.IssuedAt.After(now.Add(trust.ClockSkew)):
		add("it was issued in the future (%s); check this device's clock", stamp(cfg.IssuedAt))
	case timed && !now.Before(cfg.ExpiresAt):
		add("it expired at %s; if this device's clock is wrong, correct it", stamp(cfg.ExpiresAt))
	}

	// This device's tunnel address.
	addr, block, ok := netip.Addr{}, netip.Prefix{}, false
	if p, err := netip.ParsePrefix(cfg.Address); err != nil || !p.Addr().Is4() || p.Bits() != 32 {
		add("this device's address %q is not an IPv4 address with /32", clean(cfg.Address))
	} else if why := overlayProblem(p.Addr()); why != "" {
		add("this device's address %s %s", p.Addr(), why)
	} else {
		addr, ok = p.Addr(), true
		block = netip.PrefixFrom(addr, 16).Masked()
	}

	// Peers.
	if cfg.Peers == nil {
		add("it has no peer list")
	}
	if len(cfg.Peers) > MaxPeers {
		add("it lists %d peers; at most %d are supported", len(cfg.Peers), MaxPeers)
	}
	ids := map[string]bool{}
	keys := map[wgtypes.Key]bool{}
	addrs := map[netip.Addr]bool{}
	for i, p := range cfg.Peers {
		where := fmt.Sprintf("peer %d", i+1)
		if ValidDeviceName(p.Name) {
			where = fmt.Sprintf("peer %d (%s)", i+1, p.Name)
		} else {
			add("%s: the name %q is not valid", where, clean(p.Name))
		}
		switch {
		case !validUUID(p.DeviceID):
			add("%s: the device ID %q is not valid", where, clean(p.DeviceID))
		case p.DeviceID == e.DeviceID:
			add("%s: is this device itself", where)
		case ids[p.DeviceID]:
			add("%s: the device is listed twice", where)
		}
		ids[p.DeviceID] = true
		k, okKey := parseWireGuardKey(p.WireguardPublicKey)
		switch {
		case !okKey:
			add("%s: the WireGuard public key is not valid", where)
		case k == v.WireGuard:
			add("%s: has this device's own WireGuard key", where)
		case keys[k]:
			add("%s: the WireGuard key is listed twice", where)
		}
		keys[k] = true

		// In Phase 1 each peer is allowed exactly its own address (T-05).
		if len(p.AllowedIPs) != 1 {
			add("%s: it must have exactly one allowed address, not %d", where, len(p.AllowedIPs))
		} else if a, err := netip.ParsePrefix(p.AllowedIPs[0]); err != nil || !a.Addr().Is4() || a.Bits() != 32 {
			add("%s: its allowed address %q is not an IPv4 address with /32", where, clean(p.AllowedIPs[0]))
		} else if why := overlayProblem(a.Addr()); why != "" {
			add("%s: its allowed address %s %s", where, a.Addr(), why)
		} else {
			switch pa := a.Addr(); {
			case ok && !block.Contains(pa):
				add("%s: its address %s is outside this tenant's block %s", where, pa, block)
			case ok && pa == addr:
				add("%s: its address %s is this device's own address", where, pa)
			case addrs[pa]:
				add("%s: its address %s is given to another peer too", where, pa)
			}
			addrs[a.Addr()] = true
		}

		if p.Endpoint != nil {
			if why := endpointProblem(*p.Endpoint, block); why != "" {
				add("%s: endpoint %q %s", where, clean(*p.Endpoint), why)
			}
		}
	}
	return problems
}

// overlayProblem says why a may not be a device address, or "".
func overlayProblem(a netip.Addr) string {
	if !overlay.Contains(a) {
		return "is outside the Smart VPN range " + overlay.String()
	}
	if a.As4()[2] == 0 {
		return "is in the first /24 of its tenant block, which is kept for Smart VPN's own services"
	}
	return ""
}

// endpointProblem says why s may not be a peer's endpoint, or "".
func endpointProblem(s string, block netip.Prefix) string {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return "is not an IP address and port, such as 192.0.2.10:51820 or [2001:db8::1]:51820"
	}
	a := ap.Addr().Unmap()
	switch {
	case ap.Port() == 0:
		return "has port 0"
	case a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return "is not an address another device can reach"
	case block.IsValid() && block.Contains(a):
		return "is inside this tenant's tunnel block, which would send the tunnel into itself"
	}
	return ""
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// parseWireGuardKey accepts only the one canonical Base64 form of a non-zero
// 32-byte key, as Cloud does.
func parseWireGuardKey(s string) (wgtypes.Key, bool) {
	if len(s) != 44 {
		return wgtypes.Key{}, false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) != wgtypes.KeyLen || base64.StdEncoding.EncodeToString(raw) != s {
		return wgtypes.Key{}, false
	}
	var k wgtypes.Key
	copy(k[:], raw)
	return k, k != wgtypes.Key{}
}

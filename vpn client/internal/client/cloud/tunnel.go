package cloud

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"smartvpn/engine/internal/core/config"
	"smartvpn/engine/internal/core/jws"
	"smartvpn/engine/internal/core/trust"
)

// Files kept next to the keys. None is secret, but only the engine may change
// them: an older key set or configuration written here would undo a
// revocation, and a changed endpoint would be reported to Cloud.
const (
	KeySetFile   = "keyset.jws"    // the newest key set this device has verified
	ConfigFile   = "config.jws"    // the newest configuration this device has verified
	EndpointFile = "endpoint.json" // this device's own endpoint and listen port
)

// Remover deletes a stored file. secret.FileStore implements it.
type Remover interface {
	RemoveFile(name string) error
}

func readText(files Files, notFound error, name string) (string, bool, error) {
	data, err := files.ReadFile(name)
	if errors.Is(err, notFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return strings.TrimSpace(string(data)), true, nil
}

// LoadHeld reads the key set and configuration this device verified before,
// and checks both again against this engine's root keys. A stored file that
// no longer passes (for example after the engine was rebuilt with another
// root) is not trusted; the notes say so. notFound is the store's "no such
// file" error.
func LoadHeld(files Files, notFound error, v Verifier, now time.Time) (Held, []string, error) {
	var held Held
	var notes []string
	raw, found, err := readText(files, notFound, KeySetFile)
	if err != nil {
		return Held{}, nil, err
	}
	if found {
		ks, err := trust.VerifyKeySet(raw, v.Roots)
		if err != nil {
			notes = append(notes, fmt.Sprintf("the stored key set (%s) is ignored, because it does not pass this engine's checks: %v", KeySetFile, err))
		} else {
			held.KeySet = &ks
		}
	}
	raw, found, err = readText(files, notFound, ConfigFile)
	if err != nil {
		return Held{}, nil, err
	}
	if found {
		if held.KeySet == nil {
			notes = append(notes, fmt.Sprintf("the stored configuration (%s) is ignored, because there is no stored key set to check it with", ConfigFile))
		} else {
			check := Verifier{Roots: v.Roots, Enrollment: v.Enrollment, WireGuard: v.WireGuard}
			got, err := check.verify(ConfigAnswer{KeySet: held.KeySet.Raw, Config: raw}, now, false)
			if err != nil {
				notes = append(notes, fmt.Sprintf("the stored configuration (%s) is ignored, because it does not pass this engine's checks: %v", ConfigFile, err))
			} else {
				held.Config = &got
			}
		}
	}
	return held, notes, nil
}

// SaveVerified stores a verified key set and configuration, so that an older
// one is never accepted afterwards and the configuration can be used while
// Cloud cannot be reached, until it expires.
func SaveVerified(files Files, v Verified) error {
	if err := files.WriteFile(KeySetFile, []byte(v.KeySet.Raw+"\n")); err != nil {
		return err
	}
	return files.WriteFile(ConfigFile, []byte(v.Raw+"\n"))
}

// AdoptKeySet checks the key set Cloud sent with the enrollment answer
// (D-SVPN-019 point 4) against this engine's roots, as every later key set is
// checked. held is the key set this device already has, if any: an older one
// is refused, so enrollment cannot lower it. Storing the result with
// SaveKeySet makes the device refuse older key sets from enrollment on,
// rather than only from its first configuration.
func AdoptKeySet(raw string, roots []ed25519.PublicKey, held *trust.KeySet) (trust.KeySet, error) {
	ks, err := trust.VerifyKeySet(raw, roots)
	if err != nil {
		return trust.KeySet{}, err
	}
	if held != nil {
		if err := trust.CheckNotOlder(*held, ks); err != nil {
			return trust.KeySet{}, err
		}
	}
	return ks, nil
}

// SaveKeySet stores a verified key set on its own, as at enrollment, before
// the device has any configuration.
func SaveKeySet(files Files, ks trust.KeySet) error {
	return files.WriteFile(KeySetFile, []byte(ks.Raw+"\n"))
}

// ForgetConfig deletes the stored configuration, for example once Cloud says
// the device is revoked. The key set stays: it belongs to no device.
func ForgetConfig(r Remover) error { return r.RemoveFile(ConfigFile) }

// LocalEndpoint is what this device knows about its own reachability, which
// Cloud does not tell it (D-SVPN-018 §6).
type LocalEndpoint struct {
	// Endpoint is where other devices can reach this one (IP:port), as
	// reported to Cloud. Empty: this device only makes outgoing connections.
	Endpoint string `json:"endpoint,omitempty"`
	// ListenPort is the local UDP port WireGuard listens on. 0: any port.
	ListenPort int `json:"listenPort,omitempty"`
}

// LoadLocalEndpoint reads the device's endpoint settings; none stored means
// none set.
func LoadLocalEndpoint(files Files, notFound error) (LocalEndpoint, error) {
	data, err := files.ReadFile(EndpointFile)
	if errors.Is(err, notFound) {
		return LocalEndpoint{}, nil
	}
	if err != nil {
		return LocalEndpoint{}, err
	}
	var le LocalEndpoint
	if err := jws.DecodeStrict(data, &le); err != nil {
		return LocalEndpoint{}, fmt.Errorf("%s cannot be read: %w", EndpointFile, err)
	}
	if err := le.Check(); err != nil {
		return LocalEndpoint{}, fmt.Errorf("%s: %w", EndpointFile, err)
	}
	return le, nil
}

// Check validates the settings.
func (le LocalEndpoint) Check() error {
	if le.Endpoint != "" {
		if _, err := ParseEndpoint(le.Endpoint); err != nil {
			return err
		}
	}
	switch {
	case le.ListenPort < 0 || le.ListenPort > 65535:
		return fmt.Errorf("the listen port %d must be 1 to 65535, or 0 for any", le.ListenPort)
	case le.Endpoint != "" && le.ListenPort == 0:
		return errors.New("a device with an endpoint needs a fixed listen port, which its peers connect to")
	}
	return nil
}

// SaveLocalEndpoint stores the device's endpoint settings.
func SaveLocalEndpoint(files Files, le LocalEndpoint) error {
	if err := le.Check(); err != nil {
		return err
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "{\n  \"endpoint\": %q,\n  \"listenPort\": %d\n}\n", le.Endpoint, le.ListenPort)
	return files.WriteFile(EndpointFile, b.Bytes())
}

// ParseEndpoint checks an endpoint this device would report: an IP address
// and port that another device could reach.
func ParseEndpoint(s string) (netip.AddrPort, error) {
	if why := endpointProblem(s, netip.Prefix{}); why != "" {
		return netip.AddrPort{}, fmt.Errorf("the endpoint %q %s", clean(s), why)
	}
	ap, _ := netip.ParseAddrPort(s)
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}

type endpointBody struct {
	Endpoint *string `json:"endpoint"`
}

// ReportEndpoint tells Cloud where other devices can reach this one, with a
// signed request. An empty endpoint clears it: this device then only makes
// outgoing connections. Cloud passes the endpoint to this device's peers.
func (c *Client) ReportEndpoint(ctx context.Context, endpoint string) error {
	var body endpointBody
	var want netip.AddrPort
	if endpoint != "" {
		ap, err := ParseEndpoint(endpoint)
		if err != nil {
			return err
		}
		s := ap.String()
		body.Endpoint, want = &s, ap
	}
	var out endpointBody
	if err := c.call(ctx, http.MethodPut, "endpoint", body, true, http.StatusOK, &out); err != nil {
		return err
	}
	switch {
	case out.Endpoint == nil && body.Endpoint == nil:
		return nil
	case out.Endpoint == nil || body.Endpoint == nil:
		return &ProtocolError{Problem: "Cloud's answer does not repeat the endpoint that was sent"}
	}
	got, err := netip.ParseAddrPort(*out.Endpoint)
	if err != nil || netip.AddrPortFrom(got.Addr().Unmap(), got.Port()) != want {
		return &ProtocolError{Problem: fmt.Sprintf("Cloud recorded the endpoint %q, not %s", clean(*out.Endpoint), want)}
	}
	return nil
}

// Keepalive is how often a device that cannot be reached sends a packet to a
// peer that can, so the NAT in front of it keeps the way back open.
const Keepalive = 25 * time.Second

// DefaultInterface is the WireGuard interface the engine builds from Cloud's
// configuration.
const DefaultInterface = "svpn0"

// TunnelFile turns a verified configuration into the engine's own tunnel
// configuration, which config.Validate then checks again with the Slice 2
// rules (reserved and overlapping ranges, endpoints inside the tunnel). Peers
// are named by device ID, which is unique and fits the interface's naming
// rules; Cloud's display names stay in Verified.
func TunnelFile(v Verified, iface string, local LocalEndpoint) config.File {
	f := config.File{
		Interface: config.Interface{Name: iface, Address: v.Config.Address, ListenPort: local.ListenPort},
		Roles:     v.Config.Roles,
		Peers:     []config.Peer{},
	}
	for _, p := range v.Config.Peers {
		fp := config.Peer{Name: p.DeviceID, PublicKey: p.WireguardPublicKey, AllowedIPs: p.AllowedIPs}
		if p.Endpoint != nil {
			ap, _ := netip.ParseAddrPort(*p.Endpoint)
			fp.Endpoint = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
			if local.Endpoint == "" {
				fp.PersistentKeepaliveSeconds = int(Keepalive / time.Second)
			}
		}
		f.Peers = append(f.Peers, fp)
	}
	return f
}

// Unreachable lists the peers that have no endpoint while this device has
// none either. Neither side can start a connection, so none is tried; they
// stay in the configuration, which keeps their traffic in the tunnel instead
// of letting it out onto the local network.
func Unreachable(v Verified, local LocalEndpoint) []Peer {
	if local.Endpoint != "" {
		return nil
	}
	var out []Peer
	for _, p := range v.Config.Peers {
		if p.Endpoint == nil {
			out = append(out, p)
		}
	}
	return out
}

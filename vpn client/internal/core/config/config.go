// Package config reads and checks the engine's configuration file.
//
// The file says what the WireGuard interface should look like: its name,
// overlay address, port and peers. It never contains a private key; the engine
// loads that from the local key store. Unknown fields are refused, so a
// misspelt or unsupported option fails loudly instead of being ignored.
package config

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"smartvpn/engine/internal/roles"
)

// MaxFileSize is the largest configuration file accepted.
const MaxFileSize = 1 << 20

// DefaultMTU leaves room for WireGuard's 80 bytes of overhead on a 1500-byte
// IPv6 path (Slice 1, S1-09).
const DefaultMTU = 1420

// MaxPeers bounds a configuration until scale targets are decided.
const MaxPeers = 256

// File is the configuration file as written.
type File struct {
	Interface  Interface `json:"interface"`
	Peers      []Peer    `json:"peers"`
	FullTunnel bool      `json:"full_tunnel"`
	Roles      []string  `json:"roles"`
}

// Interface describes the local WireGuard interface.
type Interface struct {
	Name       string `json:"name"`
	Address    string `json:"address"`
	ListenPort int    `json:"listen_port"`
	MTU        int    `json:"mtu"`
}

// Peer describes one remote WireGuard peer.
type Peer struct {
	Name                       string   `json:"name"`
	PublicKey                  string   `json:"public_key"`
	AllowedIPs                 []string `json:"allowed_ips"`
	Endpoint                   string   `json:"endpoint"`
	PersistentKeepaliveSeconds int      `json:"persistent_keepalive_seconds"`
}

// Desired is a checked configuration, ready for the engine.
type Desired struct {
	Interface DesiredInterface
	Peers     []DesiredPeer
	Roles     []roles.Role
}

type DesiredInterface struct {
	Name       string
	Address    netip.Prefix // host address and prefix length, e.g. 10.201.0.1/32
	ListenPort int          // 0 lets the kernel choose
	MTU        int
}

type DesiredPeer struct {
	Name                string
	PublicKey           wgtypes.Key
	AllowedIPs          []netip.Prefix // canonical, sorted
	Endpoint            netip.AddrPort // zero when the peer connects to us
	PersistentKeepalive time.Duration
}

// AllowedPrefixes returns every peer's allowed ranges.
func (d Desired) AllowedPrefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range d.Peers {
		out = append(out, p.AllowedIPs...)
	}
	return out
}

// ValidationError lists every problem found in a configuration.
type ValidationError struct {
	Problems []string
}

func (e *ValidationError) Error() string {
	return "configuration refused:\n  - " + strings.Join(e.Problems, "\n  - ")
}

func refused(format string, a ...any) error {
	return &ValidationError{Problems: []string{fmt.Sprintf(format, a...)}}
}

// Parse decodes a configuration file strictly. Problems with the content are
// returned as a *ValidationError.
func Parse(r io.Reader) (File, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxFileSize+1))
	if err != nil {
		return File{}, fmt.Errorf("read configuration: %w", err)
	}
	if len(data) > MaxFileSize {
		return File{}, refused("configuration is larger than %d bytes", MaxFileSize)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return File{}, refused("configuration is not valid JSON for this engine: %v", err)
	}
	if dec.More() {
		return File{}, refused("configuration is not valid: unexpected data after the JSON object")
	}
	return f, nil
}

var (
	ifaceName = regexp.MustCompile(`^[a-z][a-z0-9]{0,14}$`)
	peerName  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

// Address ranges that must never be sent into the tunnel.
var reserved = []struct {
	p    netip.Prefix
	what string
}{
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local"},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast"},
	{netip.MustParsePrefix("::1/128"), "loopback"},
	{netip.MustParsePrefix("fe80::/10"), "link-local"},
	{netip.MustParsePrefix("ff00::/8"), "multicast"},
}

// ValidInterfaceName reports whether name is acceptable as interface.name.
func ValidInterfaceName(name string) bool { return ifaceName.MatchString(name) }

// Validate checks a configuration and converts it to Desired. ourPublic is
// this machine's public key, used to refuse a peer that is ourselves; pass the
// zero key when it is not known.
func Validate(f File, ourPublic wgtypes.Key) (Desired, error) {
	var bad []string
	add := func(format string, a ...any) { bad = append(bad, fmt.Sprintf(format, a...)) }
	var d Desired

	// Interface.
	d.Interface.Name = f.Interface.Name
	if !ifaceName.MatchString(f.Interface.Name) {
		add("interface.name %q must be 1-15 characters: a lower-case letter, then letters or digits", f.Interface.Name)
	}
	if f.Interface.Address == "" {
		add("interface.address is required, for example 10.201.0.1/32")
	} else if pfx, err := netip.ParsePrefix(f.Interface.Address); err != nil {
		add("interface.address %q is not an address with a prefix length, for example 10.201.0.1/32", f.Interface.Address)
	} else if a := pfx.Addr(); a.Is4In6() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() {
		add("interface.address %s is not a usable unicast address", pfx)
	} else if pfx.Masked().Addr() == a && pfx.Bits() != a.BitLen() {
		add("interface.address %s is a network, not a host address", pfx)
	} else {
		d.Interface.Address = pfx
	}
	if p := f.Interface.ListenPort; p < 0 || p > 65535 {
		add("interface.listen_port %d must be 0 (any) or 1-65535", p)
	}
	d.Interface.ListenPort = f.Interface.ListenPort
	switch m := f.Interface.MTU; {
	case m == 0:
		d.Interface.MTU = DefaultMTU
	case m < 1280 || m > 1420:
		add("interface.mtu %d must be between 1280 and 1420", m)
	default:
		d.Interface.MTU = m
	}

	// Routing scope.
	if f.FullTunnel {
		add("full_tunnel is not supported yet: sending all traffic through the tunnel needs DNS and leak protection designed first (Slice 4)")
	}

	// Roles.
	active, problems := roles.Resolve(f.Roles)
	bad = append(bad, problems...)
	d.Roles = active

	// Peers.
	if len(f.Peers) > MaxPeers {
		add("%d peers is more than the current limit of %d", len(f.Peers), MaxPeers)
	}
	names := map[string]bool{}
	keys := map[wgtypes.Key]string{}
	type owned struct {
		p    netip.Prefix
		peer string
	}
	var claimed []owned
	for i, p := range f.Peers {
		label := fmt.Sprintf("peers[%d]", i)
		if p.Name != "" {
			label = fmt.Sprintf("peer %q", p.Name)
		}
		dp := DesiredPeer{Name: p.Name}

		switch {
		case !peerName.MatchString(p.Name):
			add("%s: name must be 1-63 characters of lower-case letters, digits and hyphens", label)
		case names[p.Name]:
			add("%s: name is used by another peer", label)
		}
		names[p.Name] = true

		if k, err := wgtypes.ParseKey(p.PublicKey); err != nil {
			add("%s: public_key is not a valid WireGuard public key", label)
		} else if k == (wgtypes.Key{}) {
			add("%s: public_key is all zeros", label)
		} else if ourPublic != (wgtypes.Key{}) && k == ourPublic {
			add("%s: public_key is this machine's own key", label)
		} else if other, dup := keys[k]; dup {
			add("%s: public_key is already used by peer %q", label, other)
		} else {
			keys[k] = p.Name
			dp.PublicKey = k
		}

		if len(p.AllowedIPs) == 0 {
			add("%s: allowed_ips must list at least one range", label)
		}
		for _, s := range p.AllowedIPs {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				add("%s: allowed_ips entry %q is not an address range, for example 10.201.0.2/32", label, s)
				continue
			}
			if problem := checkAllowed(pfx); problem != "" {
				add("%s: allowed_ips entry %s %s", label, pfx, problem)
				continue
			}
			for _, c := range claimed {
				if c.p.Overlaps(pfx) {
					if c.peer == p.Name {
						add("%s: allowed_ips entries %s and %s overlap", label, c.p, pfx)
					} else {
						add("%s: allowed_ips entry %s overlaps %s of peer %q; each address may belong to one peer only", label, pfx, c.p, c.peer)
					}
				}
			}
			claimed = append(claimed, owned{pfx, p.Name})
			dp.AllowedIPs = append(dp.AllowedIPs, pfx)
		}
		SortPrefixes(dp.AllowedIPs)

		if p.Endpoint != "" {
			ap, err := netip.ParseAddrPort(p.Endpoint)
			switch {
			case err != nil:
				add("%s: endpoint %q must be an IP address and port, for example 192.0.2.10:51820 (host names are not supported yet)", label, p.Endpoint)
			case ap.Port() == 0:
				add("%s: endpoint %s has port 0", label, ap)
			case ap.Addr().IsUnspecified() || ap.Addr().IsMulticast():
				add("%s: endpoint %s is not a usable address", label, ap)
			default:
				dp.Endpoint = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
			}
		}

		if k := p.PersistentKeepaliveSeconds; k < 0 || k > 65535 {
			add("%s: persistent_keepalive_seconds %d must be 0 (off) to 65535", label, k)
		} else {
			dp.PersistentKeepalive = time.Duration(k) * time.Second
		}

		d.Peers = append(d.Peers, dp)
	}

	// An endpoint inside a tunnel range would send the tunnel's own packets
	// into the tunnel.
	for _, dp := range d.Peers {
		if !dp.Endpoint.IsValid() {
			continue
		}
		for _, c := range claimed {
			if c.p.Contains(dp.Endpoint.Addr()) {
				add("peer %q: endpoint %s is inside allowed range %s of peer %q, which would loop the tunnel into itself", dp.Name, dp.Endpoint, c.p, c.peer)
			}
		}
	}

	if len(bad) > 0 {
		return Desired{}, &ValidationError{Problems: bad}
	}
	return d, nil
}

// checkAllowed returns why a range may not be routed into the tunnel, or "".
func checkAllowed(p netip.Prefix) string {
	a := p.Addr()
	switch {
	case a.Is4In6():
		return "is an IPv4-mapped IPv6 range; write it as IPv4"
	case p != p.Masked():
		return fmt.Sprintf("is not a network address; did you mean %s?", p.Masked())
	case p.Bits() == 0:
		return "would send all traffic through the tunnel; that is full_tunnel, which is not supported yet"
	case a.Is4() && p.Bits() < 8, a.Is6() && p.Bits() < 16:
		return "is too broad; split it into the ranges this peer really serves"
	}
	for _, r := range reserved {
		if r.p.Overlaps(p) {
			return "overlaps the " + r.what + " range " + r.p.String()
		}
	}
	return ""
}

// SortPrefixes orders prefixes by address, then length.
func SortPrefixes(ps []netip.Prefix) {
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return cmp.Compare(a.Bits(), b.Bits())
	})
}

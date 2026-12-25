// Package engine brings the system's WireGuard interface in line with a
// checked configuration, then proves it did.
//
// Apply works in three steps: compare the configuration with what the system
// has (MakePlan), make only those changes, then read the system again and
// compare once more. The second comparison must find nothing left to do, or
// Apply reports a verification failure. Running Apply twice in a row makes no
// changes the second time, so a running tunnel is not disturbed.
package engine

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"smartvpn/engine/internal/core/config"
	"smartvpn/engine/internal/core/wgdevice"
)

// Plan is the list of changes needed. The zero Plan changes nothing.
type Plan struct {
	Interface     string
	CreateLink    bool
	SetMTU        int // 0 means leave as is
	SetPrivateKey bool
	SetListenPort int // 0 means leave as is
	Peers         []PeerChange
	AddAddresses  []netip.Prefix
	DelAddresses  []netip.Prefix
	SetUp         bool
	AddRoutes     []netip.Prefix
	DelRoutes     []netip.Prefix
}

type PeerAction string

const (
	AddPeer    PeerAction = "add"
	UpdatePeer PeerAction = "update"
	RemovePeer PeerAction = "remove"
)

type PeerChange struct {
	Action    PeerAction
	Name      string // empty for a peer that is not in the configuration
	PublicKey wgtypes.Key
	Why       []string
	want      config.DesiredPeer
}

// Empty reports whether the system already matches.
func (p Plan) Empty() bool {
	return !p.CreateLink && p.SetMTU == 0 && !p.SetPrivateKey && p.SetListenPort == 0 &&
		len(p.Peers) == 0 && len(p.AddAddresses) == 0 && len(p.DelAddresses) == 0 &&
		!p.SetUp && len(p.AddRoutes) == 0 && len(p.DelRoutes) == 0
}

// Lines describes the plan for people. It contains public keys only.
func (p Plan) Lines() []string {
	var out []string
	add := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	if p.CreateLink {
		add("create WireGuard interface %s", p.Interface)
	}
	if p.SetMTU != 0 {
		add("set MTU to %d", p.SetMTU)
	}
	if p.SetPrivateKey {
		add("load this machine's private key from the key store into %s", p.Interface)
	}
	if p.SetListenPort != 0 {
		add("listen on UDP port %d", p.SetListenPort)
	}
	for _, c := range p.Peers {
		who := c.Name
		if who == "" {
			who = "(not in configuration)"
		}
		line := fmt.Sprintf("%s peer %s %s", c.Action, who, short(c.PublicKey))
		if len(c.Why) > 0 {
			line += ": " + strings.Join(c.Why, ", ")
		}
		out = append(out, line)
	}
	for _, a := range p.AddAddresses {
		add("add address %s", a)
	}
	for _, a := range p.DelAddresses {
		add("remove address %s", a)
	}
	if p.SetUp {
		add("bring %s up", p.Interface)
	}
	for _, r := range p.AddRoutes {
		add("add route %s via %s", r, p.Interface)
	}
	for _, r := range p.DelRoutes {
		add("remove route %s via %s", r, p.Interface)
	}
	return out
}

// MakePlan compares the configuration with the system. ourPublic is the
// public key of the private key in the key store.
func MakePlan(d config.Desired, st wgdevice.State, ourPublic wgtypes.Key) Plan {
	p := Plan{Interface: d.Interface.Name}
	if !st.Exists {
		p.CreateLink = true
	}
	if st.MTU != d.Interface.MTU && st.Exists {
		p.SetMTU = d.Interface.MTU
	}
	if !st.HasPrivateKey || st.PublicKey != ourPublic {
		p.SetPrivateKey = true
	}
	if d.Interface.ListenPort != 0 && st.ListenPort != d.Interface.ListenPort {
		p.SetListenPort = d.Interface.ListenPort
	}

	have := map[wgtypes.Key]wgdevice.Peer{}
	for _, cur := range st.Peers {
		have[cur.PublicKey] = cur
	}
	want := map[wgtypes.Key]bool{}
	for _, dp := range d.Peers {
		want[dp.PublicKey] = true
		cur, ok := have[dp.PublicKey]
		if !ok {
			p.Peers = append(p.Peers, PeerChange{Action: AddPeer, Name: dp.Name, PublicKey: dp.PublicKey, want: dp})
			continue
		}
		var why []string
		curIPs := slices.Clone(cur.AllowedIPs)
		config.SortPrefixes(curIPs)
		if !slices.Equal(curIPs, dp.AllowedIPs) {
			why = append(why, "allowed ranges differ")
		}
		// With no endpoint configured, the peer connects to us and the
		// address WireGuard learned is kept.
		if dp.Endpoint.IsValid() && cur.Endpoint != dp.Endpoint {
			why = append(why, "endpoint differs")
		}
		if cur.PersistentKeepalive != dp.PersistentKeepalive {
			why = append(why, "keepalive differs")
		}
		if len(why) > 0 {
			p.Peers = append(p.Peers, PeerChange{Action: UpdatePeer, Name: dp.Name, PublicKey: dp.PublicKey, Why: why, want: dp})
		}
	}
	for _, cur := range st.Peers {
		if !want[cur.PublicKey] {
			p.Peers = append(p.Peers, PeerChange{Action: RemovePeer, PublicKey: cur.PublicKey})
		}
	}

	if !slices.Contains(st.Addresses, d.Interface.Address) {
		p.AddAddresses = append(p.AddAddresses, d.Interface.Address)
	}
	for _, a := range st.Addresses {
		if a != d.Interface.Address {
			p.DelAddresses = append(p.DelAddresses, a)
		}
	}

	if !st.Up {
		p.SetUp = true
	}

	wantRoutes := d.AllowedPrefixes()
	config.SortPrefixes(wantRoutes)
	haveRoute := map[netip.Prefix]bool{}
	for _, r := range st.Routes {
		haveRoute[r.Dst] = true
	}
	for _, r := range wantRoutes {
		if !haveRoute[r] {
			p.AddRoutes = append(p.AddRoutes, r)
		}
	}
	for _, r := range st.Routes {
		if r.Static && !slices.Contains(wantRoutes, r.Dst) {
			p.DelRoutes = append(p.DelRoutes, r.Dst)
		}
	}
	return p
}

// wireGuardConfig turns the WireGuard part of a plan into a wgctrl change.
// The private key is added by the caller, at the last moment.
func (p Plan) wireGuardConfig() (wgtypes.Config, bool) {
	var cfg wgtypes.Config
	changed := false
	if p.SetListenPort != 0 {
		port := p.SetListenPort
		cfg.ListenPort = &port
		changed = true
	}
	for _, c := range p.Peers {
		changed = true
		if c.Action == RemovePeer {
			cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: c.PublicKey, Remove: true})
			continue
		}
		keepalive := c.want.PersistentKeepalive
		pc := wgtypes.PeerConfig{
			PublicKey:                   c.PublicKey,
			ReplaceAllowedIPs:           true,
			AllowedIPs:                  toIPNets(c.want.AllowedIPs),
			PersistentKeepaliveInterval: &keepalive,
		}
		if c.want.Endpoint.IsValid() {
			pc.Endpoint = udpAddr(c.want.Endpoint)
		}
		cfg.Peers = append(cfg.Peers, pc)
	}
	return cfg, changed || p.SetPrivateKey
}

func short(k wgtypes.Key) string {
	s := k.String()
	return "(" + s[:8] + "…)"
}

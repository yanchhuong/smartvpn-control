// Package wgfake is an in-memory wgdevice.Device for tests. It records every
// changing call (never key material) and never touches the real system.
package wgfake

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"smartvpn/engine/internal/core/wgdevice"
)

// Device is an in-memory system with WireGuard interfaces.
type Device struct {
	Links     map[string]*wgdevice.State
	Calls     []string // changing calls only, never key material
	Conflicts []string
	// DropLastRange makes ConfigureWireGuard silently lose a peer's last
	// allowed range, to prove that verification notices.
	DropLastRange bool
}

// New returns a system with no interfaces.
func New() *Device { return &Device{Links: map[string]*wgdevice.State{}} }

func (f *Device) record(format string, a ...any) {
	f.Calls = append(f.Calls, fmt.Sprintf(format, a...))
}

func (f *Device) managed(name string) (*wgdevice.State, error) {
	st, ok := f.Links[name]
	if !ok {
		return nil, fmt.Errorf("interface %s does not exist", name)
	}
	if !st.Managed {
		return nil, errors.New("not managed")
	}
	return st, nil
}

func (f *Device) Read(name string) (wgdevice.State, error) {
	st, ok := f.Links[name]
	if !ok {
		return wgdevice.State{}, nil
	}
	c := *st
	c.Addresses = slices.Clone(st.Addresses)
	c.Routes = slices.Clone(st.Routes)
	c.Peers = nil
	for _, p := range st.Peers {
		p.AllowedIPs = slices.Clone(p.AllowedIPs)
		c.Peers = append(c.Peers, p)
	}
	return c, nil
}

func (f *Device) CreateLink(name string, mtu int) error {
	f.record("create %s mtu %d", name, mtu)
	if _, ok := f.Links[name]; ok {
		return errors.New("exists")
	}
	f.Links[name] = &wgdevice.State{Exists: true, IsWireGuard: true, Managed: true, MTU: mtu}
	return nil
}

func (f *Device) SetMTU(name string, mtu int) error {
	f.record("mtu %s %d", name, mtu)
	st, err := f.managed(name)
	if err == nil {
		st.MTU = mtu
	}
	return err
}

func (f *Device) SetUp(name string) error {
	f.record("up %s", name)
	st, err := f.managed(name)
	if err == nil {
		st.Up = true
	}
	return err
}

func (f *Device) ConfigureWireGuard(name string, cfg wgtypes.Config) error {
	f.record("configure %s key=%t peers=%d", name, cfg.PrivateKey != nil, len(cfg.Peers))
	st, err := f.managed(name)
	if err != nil {
		return err
	}
	if cfg.PrivateKey != nil {
		st.HasPrivateKey = true
		st.PublicKey = cfg.PrivateKey.PublicKey()
	}
	if cfg.ListenPort != nil {
		st.ListenPort = *cfg.ListenPort
	}
	for _, pc := range cfg.Peers {
		i := slices.IndexFunc(st.Peers, func(p wgdevice.Peer) bool { return p.PublicKey == pc.PublicKey })
		if pc.Remove {
			if i >= 0 {
				st.Peers = slices.Delete(st.Peers, i, i+1)
			}
			continue
		}
		if i < 0 {
			st.Peers = append(st.Peers, wgdevice.Peer{PublicKey: pc.PublicKey})
			i = len(st.Peers) - 1
		}
		p := &st.Peers[i]
		if pc.ReplaceAllowedIPs {
			p.AllowedIPs = nil
			for _, n := range pc.AllowedIPs {
				p.AllowedIPs = append(p.AllowedIPs, fromIPNet(n))
			}
			if f.DropLastRange && len(p.AllowedIPs) > 0 {
				p.AllowedIPs = p.AllowedIPs[:len(p.AllowedIPs)-1]
			}
		}
		if pc.Endpoint != nil {
			ap := pc.Endpoint.AddrPort()
			p.Endpoint = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		}
		if pc.PersistentKeepaliveInterval != nil {
			p.PersistentKeepalive = *pc.PersistentKeepaliveInterval
		}
	}
	return nil
}

func (f *Device) AddAddress(name string, p netip.Prefix) error {
	f.record("addr add %s %s", name, p)
	st, err := f.managed(name)
	if err == nil {
		st.Addresses = append(st.Addresses, p)
	}
	return err
}

func (f *Device) RemoveAddress(name string, p netip.Prefix) error {
	f.record("addr del %s %s", name, p)
	st, err := f.managed(name)
	if err == nil {
		st.Addresses = slices.DeleteFunc(st.Addresses, func(a netip.Prefix) bool { return a == p })
	}
	return err
}

func (f *Device) AddRoute(name string, dst netip.Prefix) error {
	f.record("route add %s %s", name, dst)
	st, err := f.managed(name)
	if err != nil {
		return err
	}
	if !st.Up {
		return errors.New("network is down")
	}
	st.Routes = append(st.Routes, wgdevice.Route{Dst: dst, Static: true})
	return nil
}

func (f *Device) RemoveRoute(name string, dst netip.Prefix) error {
	f.record("route del %s %s", name, dst)
	st, err := f.managed(name)
	if err == nil {
		st.Routes = slices.DeleteFunc(st.Routes, func(r wgdevice.Route) bool { return r.Dst == dst })
	}
	return err
}

func (f *Device) RouteVia(dst netip.Addr) (string, error) {
	for name, st := range f.Links {
		for _, r := range st.Routes {
			if st.Up && r.Dst.Contains(dst) {
				return name, nil
			}
		}
	}
	return "", nil
}

func (f *Device) ConflictingRoutes(string, []netip.Prefix) ([]string, error) {
	return f.Conflicts, nil
}

func (f *Device) DeleteLink(name string) error {
	f.record("delete %s", name)
	if _, err := f.managed(name); err != nil {
		return err
	}
	delete(f.Links, name)
	return nil
}

func (f *Device) Close() error { return nil }

func fromIPNet(n net.IPNet) netip.Prefix {
	a, _ := netip.AddrFromSlice(n.IP)
	ones, _ := n.Mask.Size()
	return netip.PrefixFrom(a.Unmap(), ones)
}

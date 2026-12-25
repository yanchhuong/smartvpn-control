//go:build linux

package wgdevice

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type linuxDevice struct {
	wg *wgctrl.Client
}

// Open connects to the kernel's WireGuard and routing interfaces. It needs
// the CAP_NET_ADMIN capability (run as root).
func Open() (Device, error) {
	c, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("open WireGuard control: %w", err)
	}
	return &linuxDevice{wg: c}, nil
}

func (d *linuxDevice) Close() error { return d.wg.Close() }

func (d *linuxDevice) link(name string) (netlink.Link, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		var nf netlink.LinkNotFoundError
		if errors.As(err, &nf) {
			return nil, nil
		}
		return nil, fmt.Errorf("look up interface %s: %w", name, err)
	}
	return l, nil
}

// managedLink returns the link only if the engine owns it.
func (d *linuxDevice) managedLink(name string) (netlink.Link, error) {
	l, err := d.link(name)
	if err != nil {
		return nil, err
	}
	if l == nil {
		return nil, fmt.Errorf("interface %s does not exist", name)
	}
	if l.Type() != "wireguard" || l.Attrs().Alias != ManagedAlias {
		return nil, fmt.Errorf("interface %s is not managed by the Smart VPN engine; refusing to change it", name)
	}
	return l, nil
}

func (d *linuxDevice) Read(name string) (State, error) {
	var st State
	l, err := d.link(name)
	if err != nil || l == nil {
		return st, err
	}
	a := l.Attrs()
	st.Exists = true
	st.IsWireGuard = l.Type() == "wireguard"
	st.Managed = st.IsWireGuard && a.Alias == ManagedAlias
	st.Up = a.Flags&net.FlagUp != 0
	st.MTU = a.MTU
	if !st.IsWireGuard {
		return st, nil
	}

	addrs, err := netlink.AddrList(l, netlink.FAMILY_ALL)
	if err != nil {
		return st, fmt.Errorf("list addresses on %s: %w", name, err)
	}
	for _, ad := range addrs {
		p, ok := prefixFromIPNet(ad.IPNet, false)
		if ok && !p.Addr().IsLinkLocalUnicast() {
			st.Addresses = append(st.Addresses, p)
		}
	}

	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL,
		&netlink.Route{LinkIndex: a.Index, Table: unix.RT_TABLE_MAIN},
		netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE)
	if err != nil {
		return st, fmt.Errorf("list routes on %s: %w", name, err)
	}
	for _, r := range routes {
		p, ok := prefixFromIPNet(r.Dst, true)
		if !ok || p.Addr().IsLinkLocalUnicast() || p.Addr().IsMulticast() {
			continue
		}
		st.Routes = append(st.Routes, Route{Dst: p, Static: r.Protocol == unix.RTPROT_STATIC})
	}

	dev, err := d.wg.Device(name)
	if err != nil {
		return st, fmt.Errorf("read WireGuard settings of %s: %w", name, err)
	}
	// Keep only whether a private key is set; drop the key itself at once.
	st.HasPrivateKey = dev.PrivateKey != (wgtypes.Key{})
	dev.PrivateKey = wgtypes.Key{}
	st.PublicKey = dev.PublicKey
	st.ListenPort = dev.ListenPort
	for i := range dev.Peers {
		wp := &dev.Peers[i]
		wp.PresharedKey = wgtypes.Key{}
		p := Peer{
			PublicKey:           wp.PublicKey,
			PersistentKeepalive: wp.PersistentKeepaliveInterval,
			LastHandshake:       wp.LastHandshakeTime,
			ReceiveBytes:        wp.ReceiveBytes,
			TransmitBytes:       wp.TransmitBytes,
		}
		if wp.Endpoint != nil {
			if ap := wp.Endpoint.AddrPort(); ap.IsValid() {
				p.Endpoint = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
			}
		}
		for j := range wp.AllowedIPs {
			if pfx, ok := prefixFromIPNet(&wp.AllowedIPs[j], true); ok {
				p.AllowedIPs = append(p.AllowedIPs, pfx)
			}
		}
		st.Peers = append(st.Peers, p)
	}
	return st, nil
}

func (d *linuxDevice) CreateLink(name string, mtu int) error {
	la := netlink.NewLinkAttrs()
	la.Name = name
	la.MTU = mtu
	link := &netlink.Wireguard{LinkAttrs: la}
	if err := netlink.LinkAdd(link); err != nil {
		return fmt.Errorf("create interface %s: %w", name, err)
	}
	// The kernel ignores an alias given at creation, so mark the interface
	// as ours in a second step. If that fails, do not leave behind an
	// interface the engine would then refuse to manage.
	if err := netlink.LinkSetAlias(link, ManagedAlias); err != nil {
		delErr := netlink.LinkDel(link)
		return errors.Join(fmt.Errorf("mark interface %s as managed: %w", name, err), delErr)
	}
	return nil
}

func (d *linuxDevice) SetMTU(name string, mtu int) error {
	l, err := d.managedLink(name)
	if err != nil {
		return err
	}
	return wrap("set MTU", name, netlink.LinkSetMTU(l, mtu))
}

func (d *linuxDevice) SetUp(name string) error {
	l, err := d.managedLink(name)
	if err != nil {
		return err
	}
	return wrap("bring up", name, netlink.LinkSetUp(l))
}

func (d *linuxDevice) ConfigureWireGuard(name string, cfg wgtypes.Config) error {
	if _, err := d.managedLink(name); err != nil {
		return err
	}
	// The wgctrl error never contains the key.
	return wrap("configure WireGuard on", name, d.wg.ConfigureDevice(name, cfg))
}

func (d *linuxDevice) AddAddress(name string, p netip.Prefix) error {
	l, err := d.managedLink(name)
	if err != nil {
		return err
	}
	return wrap("add address "+p.String()+" to", name, netlink.AddrAdd(l, &netlink.Addr{IPNet: ipNet(p)}))
}

func (d *linuxDevice) RemoveAddress(name string, p netip.Prefix) error {
	l, err := d.managedLink(name)
	if err != nil {
		return err
	}
	return wrap("remove address "+p.String()+" from", name, netlink.AddrDel(l, &netlink.Addr{IPNet: ipNet(p)}))
}

func (d *linuxDevice) route(l netlink.Link, dst netip.Prefix) *netlink.Route {
	r := &netlink.Route{
		LinkIndex: l.Attrs().Index,
		Dst:       ipNet(dst),
		Protocol:  unix.RTPROT_STATIC,
		Table:     unix.RT_TABLE_MAIN,
	}
	if dst.Addr().Is4() {
		r.Scope = netlink.SCOPE_LINK
	}
	return r
}

func (d *linuxDevice) AddRoute(name string, dst netip.Prefix) error {
	l, err := d.managedLink(name)
	if err != nil {
		return err
	}
	return wrap("add route "+dst.String()+" via", name, netlink.RouteAdd(d.route(l, dst)))
}

func (d *linuxDevice) RemoveRoute(name string, dst netip.Prefix) error {
	l, err := d.managedLink(name)
	if err != nil {
		return err
	}
	return wrap("remove route "+dst.String()+" via", name, netlink.RouteDel(d.route(l, dst)))
}

func (d *linuxDevice) RouteVia(dst netip.Addr) (string, error) {
	routes, err := netlink.RouteGet(net.IP(dst.AsSlice()))
	if err != nil {
		return "", fmt.Errorf("look up route to %s: %w", dst, err)
	}
	if len(routes) == 0 || routes[0].LinkIndex == 0 {
		return "", nil
	}
	l, err := netlink.LinkByIndex(routes[0].LinkIndex)
	if err != nil {
		return "", fmt.Errorf("look up interface %d: %w", routes[0].LinkIndex, err)
	}
	return l.Attrs().Name, nil
}

func (d *linuxDevice) ConflictingRoutes(name string, ranges []netip.Prefix) ([]string, error) {
	own := 0
	if l, err := d.link(name); err != nil {
		return nil, err
	} else if l != nil {
		own = l.Attrs().Index
	}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL,
		&netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, fmt.Errorf("list routes: %w", err)
	}
	var out []string
	for _, r := range routes {
		if r.LinkIndex == own {
			continue
		}
		dst, ok := prefixFromIPNet(r.Dst, true)
		if !ok || dst.Bits() == 0 || dst.Addr().IsLinkLocalUnicast() || dst.Addr().IsMulticast() {
			continue
		}
		for _, want := range ranges {
			if dst.Overlaps(want) {
				dev := "?"
				if l, err := netlink.LinkByIndex(r.LinkIndex); err == nil {
					dev = l.Attrs().Name
				}
				out = append(out, fmt.Sprintf("%s overlaps the existing route %s on %s", want, dst, dev))
			}
		}
	}
	return out, nil
}

func (d *linuxDevice) DeleteLink(name string) error {
	l, err := d.managedLink(name)
	if err != nil {
		return err
	}
	return wrap("delete", name, netlink.LinkDel(l))
}

func wrap(what, name string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s %s: %w", what, name, err)
}

func ipNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{
		IP:   net.IP(p.Addr().AsSlice()),
		Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen()),
	}
}

// prefixFromIPNet converts a kernel address or route. masked selects the
// network form (routes, allowed IPs) rather than host/length (addresses).
func prefixFromIPNet(n *net.IPNet, masked bool) (netip.Prefix, bool) {
	if n == nil {
		return netip.Prefix{}, false
	}
	a, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, bits := n.Mask.Size()
	if bits == 0 {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	if bits == 128 && a.Is4() {
		ones -= 96
	}
	p := netip.PrefixFrom(a, ones)
	if masked {
		p = p.Masked()
	}
	return p, p.IsValid()
}

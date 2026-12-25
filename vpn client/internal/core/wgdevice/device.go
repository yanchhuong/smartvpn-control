// Package wgdevice reads and changes the operating system's WireGuard
// interface, addresses and routes.
//
// The engine only manages interfaces it created: each one carries the link
// alias ManagedAlias. An interface with the same name but without that mark
// (for example one made by wg-quick) is refused, never taken over.
//
// State never contains the interface's private key. It only says whether one
// is set and what the matching public key is.
package wgdevice

import (
	"errors"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// ManagedAlias marks an interface as created by the Smart VPN engine.
const ManagedAlias = "smart-vpn-engine"

// ErrUnsupported is returned on systems without a device implementation.
var ErrUnsupported = errors.New("this system is not supported yet; the engine currently runs on Linux")

// State is what the system currently has for one interface.
type State struct {
	Exists      bool
	IsWireGuard bool
	Managed     bool // carries ManagedAlias
	Up          bool
	MTU         int

	// Addresses are the interface's own global addresses.
	Addresses []netip.Prefix
	// Routes are destinations in the main routing table that leave through
	// this interface. Static ones were added by the engine.
	Routes []Route

	HasPrivateKey bool
	PublicKey     wgtypes.Key
	ListenPort    int
	Peers         []Peer
}

type Route struct {
	Dst    netip.Prefix
	Static bool
}

type Peer struct {
	PublicKey           wgtypes.Key
	Endpoint            netip.AddrPort
	AllowedIPs          []netip.Prefix
	PersistentKeepalive time.Duration
	LastHandshake       time.Time
	ReceiveBytes        int64
	TransmitBytes       int64
}

// Device changes one system's interfaces. Every method acts on the named
// interface only.
type Device interface {
	Read(name string) (State, error)
	// CreateLink creates a WireGuard interface marked with ManagedAlias.
	CreateLink(name string, mtu int) error
	SetMTU(name string, mtu int) error
	SetUp(name string) error
	// ConfigureWireGuard applies a WireGuard change. It is the only place a
	// private key is handed to the system.
	ConfigureWireGuard(name string, cfg wgtypes.Config) error
	AddAddress(name string, p netip.Prefix) error
	RemoveAddress(name string, p netip.Prefix) error
	AddRoute(name string, dst netip.Prefix) error
	RemoveRoute(name string, dst netip.Prefix) error
	// RouteVia returns the interface the system would use to reach dst.
	RouteVia(dst netip.Addr) (string, error)
	// ConflictingRoutes lists routes on other interfaces that overlap any of
	// the given ranges. Default routes are not counted.
	ConflictingRoutes(name string, ranges []netip.Prefix) ([]string, error)
	DeleteLink(name string) error
	Close() error
}

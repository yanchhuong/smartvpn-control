// Package status reports whether each configured peer is really connected.
//
// "Connected" is shown only after checking the interface, the peer, a recent
// handshake and the routes. Anything less gets a specific state that says
// what is missing, so nobody is told a tunnel works when it does not.
package status

import (
	"fmt"
	"net/netip"
	"time"

	"smartvpn/engine/internal/core/config"
	"smartvpn/engine/internal/core/wgdevice"
)

// StaleAfter is how old a handshake may be before the session is gone.
// WireGuard rejects session keys older than 180 seconds (REJECT_AFTER_TIME).
const StaleAfter = 180 * time.Second

type State string

// Peer states, from most to least fundamental. A peer gets the first one
// that applies.
const (
	InterfaceMissing    State = "interface-missing"
	InterfaceNotManaged State = "interface-not-managed"
	InterfaceDown       State = "interface-down"
	PeerMissing         State = "peer-missing"
	WaitingForHandshake State = "waiting-for-handshake"
	HandshakeStale      State = "handshake-stale"
	RouteMissing        State = "route-missing"
	Connected           State = "connected"
)

type PeerReport struct {
	Name             string    `json:"name"`
	PublicKey        string    `json:"public_key"`
	State            State     `json:"state"`
	Detail           string    `json:"detail"`
	Endpoint         string    `json:"endpoint,omitempty"`
	LastHandshake    time.Time `json:"last_handshake,omitzero"`
	HandshakeAgeSecs int64     `json:"handshake_age_seconds,omitempty"`
	ReceiveBytes     int64     `json:"receive_bytes"`
	TransmitBytes    int64     `json:"transmit_bytes"`
}

type Report struct {
	Interface string       `json:"interface"`
	Connected bool         `json:"connected"` // every peer is connected
	Peers     []PeerReport `json:"peers"`
}

// RouteResult is the interface the system uses for a range ("" for none).
type RouteResult map[netip.Prefix]string

// Collect reads the system and evaluates every peer.
func Collect(dev wgdevice.Device, d config.Desired, now time.Time) (Report, error) {
	st, err := dev.Read(d.Interface.Name)
	if err != nil {
		return Report{}, err
	}
	routes := RouteResult{}
	if st.Exists && st.Up {
		for _, p := range d.AllowedPrefixes() {
			via, err := dev.RouteVia(p.Addr())
			if err != nil {
				return Report{}, err
			}
			routes[p] = via
		}
	}
	return Evaluate(d, st, routes, now), nil
}

// Evaluate decides each peer's state. It does no I/O.
func Evaluate(d config.Desired, st wgdevice.State, routes RouteResult, now time.Time) Report {
	r := Report{Interface: d.Interface.Name, Connected: len(d.Peers) > 0}
	have := map[string]wgdevice.Peer{}
	for _, p := range st.Peers {
		have[p.PublicKey.String()] = p
	}
	for _, dp := range d.Peers {
		pr := PeerReport{Name: dp.Name, PublicKey: dp.PublicKey.String()}
		cur, found := have[pr.PublicKey]
		if found {
			if cur.Endpoint.IsValid() {
				pr.Endpoint = cur.Endpoint.String()
			}
			pr.ReceiveBytes, pr.TransmitBytes = cur.ReceiveBytes, cur.TransmitBytes
			if !cur.LastHandshake.IsZero() {
				pr.LastHandshake = cur.LastHandshake.UTC()
				pr.HandshakeAgeSecs = int64(now.Sub(cur.LastHandshake).Round(time.Second) / time.Second)
			}
		}
		switch {
		case !st.Exists:
			pr.State, pr.Detail = InterfaceMissing, fmt.Sprintf("interface %s does not exist; run apply", d.Interface.Name)
		case !st.Managed:
			pr.State, pr.Detail = InterfaceNotManaged, fmt.Sprintf("interface %s was not created by the Smart VPN engine", d.Interface.Name)
		case !st.Up:
			pr.State, pr.Detail = InterfaceDown, fmt.Sprintf("interface %s is down; run apply", d.Interface.Name)
		case !found:
			pr.State, pr.Detail = PeerMissing, "this peer is not configured on the interface; run apply"
		case cur.LastHandshake.IsZero():
			pr.State, pr.Detail = WaitingForHandshake, "no handshake yet: the peer has not answered (is it running, and is its UDP port reachable?)"
		case now.Sub(cur.LastHandshake) > StaleAfter:
			pr.State = HandshakeStale
			pr.Detail = fmt.Sprintf("last handshake %s ago, older than %s; the peer is unreachable, or idle with no keepalive", now.Sub(cur.LastHandshake).Round(time.Second), StaleAfter)
		default:
			pr.State, pr.Detail = Connected, fmt.Sprintf("handshake %s ago; all %d allowed ranges route through %s", now.Sub(cur.LastHandshake).Round(time.Second), len(dp.AllowedIPs), d.Interface.Name)
			for _, p := range dp.AllowedIPs {
				if via := routes[p]; via != d.Interface.Name {
					pr.State = RouteMissing
					if via == "" {
						pr.Detail = fmt.Sprintf("traffic for %s has no route", p)
					} else {
						pr.Detail = fmt.Sprintf("traffic for %s leaves through %s, not %s; run apply", p, via, d.Interface.Name)
					}
					break
				}
			}
		}
		if pr.State != Connected {
			r.Connected = false
		}
		r.Peers = append(r.Peers, pr)
	}
	return r
}

package status

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"smartvpn/engine/internal/core/config"
	"smartvpn/engine/internal/core/wgdevice"
)

func TestStates(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	peerKey := k.PublicKey()
	ranges := []netip.Prefix{netip.MustParsePrefix("10.201.0.1/32")}
	d := config.Desired{
		Interface: config.DesiredInterface{Name: "svpn0"},
		Peers:     []config.DesiredPeer{{Name: "vm-a", PublicKey: peerKey, AllowedIPs: ranges}},
	}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	healthy := func() wgdevice.State {
		return wgdevice.State{
			Exists: true, IsWireGuard: true, Managed: true, Up: true,
			Peers: []wgdevice.Peer{{PublicKey: peerKey, AllowedIPs: ranges, LastHandshake: now.Add(-30 * time.Second)}},
		}
	}
	good := RouteResult{ranges[0]: "svpn0"}

	cases := []struct {
		name   string
		state  func() wgdevice.State
		routes RouteResult
		want   State
	}{
		{"connected", healthy, good, Connected},
		{"no interface", func() wgdevice.State { return wgdevice.State{} }, nil, InterfaceMissing},
		{"foreign interface", func() wgdevice.State { s := healthy(); s.Managed = false; return s }, good, InterfaceNotManaged},
		{"down", func() wgdevice.State { s := healthy(); s.Up = false; return s }, nil, InterfaceDown},
		{"peer missing", func() wgdevice.State { s := healthy(); s.Peers = nil; return s }, good, PeerMissing},
		{"never handshaked", func() wgdevice.State { s := healthy(); s.Peers[0].LastHandshake = time.Time{}; return s }, good, WaitingForHandshake},
		{"stale", func() wgdevice.State {
			s := healthy()
			s.Peers[0].LastHandshake = now.Add(-181 * time.Second)
			return s
		}, good, HandshakeStale},
		{"just fresh", func() wgdevice.State {
			s := healthy()
			s.Peers[0].LastHandshake = now.Add(-180 * time.Second)
			return s
		}, good, Connected},
		{"no route", healthy, RouteResult{ranges[0]: ""}, RouteMissing},
		{"route elsewhere", healthy, RouteResult{ranges[0]: "enp0s1"}, RouteMissing},
	}
	for _, tc := range cases {
		r := Evaluate(d, tc.state(), tc.routes, now)
		if got := r.Peers[0].State; got != tc.want {
			t.Errorf("%s: state = %s (%s), want %s", tc.name, got, r.Peers[0].Detail, tc.want)
		}
		if r.Connected != (tc.want == Connected) {
			t.Errorf("%s: overall connected = %t", tc.name, r.Connected)
		}
	}
}

func TestNoPeersIsNotConnected(t *testing.T) {
	r := Evaluate(config.Desired{Interface: config.DesiredInterface{Name: "svpn0"}},
		wgdevice.State{Exists: true, Managed: true, Up: true}, nil, time.Now())
	if r.Connected {
		t.Fatal("an interface with no peers was reported as connected")
	}
}

func TestReportHasNoPrivateKeyField(t *testing.T) {
	b, err := json.Marshal(Report{Peers: []PeerReport{{}}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(b)), "private") {
		t.Fatalf("status JSON has a private field: %s", b)
	}
}

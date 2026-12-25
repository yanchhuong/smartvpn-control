package config

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"smartvpn/engine/internal/roles"
)

func pub(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

func good(t *testing.T) File {
	return File{
		Interface: Interface{Name: "svpn0", Address: "10.201.0.2/32", ListenPort: 0},
		Peers: []Peer{{
			Name:                       "vm-a",
			PublicKey:                  pub(t).String(),
			AllowedIPs:                 []string{"10.201.0.1/32"},
			Endpoint:                   "192.168.252.2:51821",
			PersistentKeepaliveSeconds: 25,
		}},
	}
}

func TestValidConfiguration(t *testing.T) {
	f := good(t)
	d, err := Validate(f, pub(t))
	if err != nil {
		t.Fatal(err)
	}
	if d.Interface.MTU != DefaultMTU {
		t.Errorf("MTU = %d, want default %d", d.Interface.MTU, DefaultMTU)
	}
	if len(d.Roles) != 1 || d.Roles[0] != roles.Client {
		t.Errorf("roles = %v, want [client]", d.Roles)
	}
	p := d.Peers[0]
	if p.Endpoint != netip.MustParseAddrPort("192.168.252.2:51821") || p.PersistentKeepalive != 25*time.Second {
		t.Errorf("peer converted wrongly: %+v", p)
	}
}

func TestParseIsStrict(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"unknown field":     {`{"interface":{"name":"svpn0","private_key":"x"}}`, `unknown field "private_key"`},
		"trailing data":     {`{"interface":{"name":"svpn0"}} {}`, "unexpected data"},
		"wrong type":        {`{"interface":{"name":5}}`, "cannot unmarshal"},
		"not json":          {`interface: svpn0`, "not valid"},
		"top-level unknown": {`{"dns":["1.1.1.1"]}`, `unknown field "dns"`},
	} {
		_, err := Parse(strings.NewReader(tc.in))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want it to mention %q", name, err, tc.want)
		}
	}
	big := `{"interface":{"name":"` + strings.Repeat("a", MaxFileSize) + `"}}`
	if _, err := Parse(strings.NewReader(big)); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized file: error = %v", err)
	}
}

func TestParseErrorDoesNotEchoValues(t *testing.T) {
	// A key pasted into the wrong field must not be repeated in the error.
	secretish := "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY="
	_, err := Parse(strings.NewReader(`{"interface":{"name":"svpn0","listen_port":"` + secretish + `"}}`))
	if err == nil || strings.Contains(err.Error(), secretish) {
		t.Fatalf("error = %v; it must not contain the value", err)
	}
}

func TestRejections(t *testing.T) {
	ours := pub(t)
	other := pub(t).String()
	cases := []struct {
		name   string
		change func(f *File)
		want   string
	}{
		{"bad interface name", func(f *File) { f.Interface.Name = "Svpn-0" }, "interface.name"},
		{"long interface name", func(f *File) { f.Interface.Name = "abcdefghijklmnop" }, "interface.name"},
		{"no address", func(f *File) { f.Interface.Address = "" }, "interface.address is required"},
		{"address without length", func(f *File) { f.Interface.Address = "10.201.0.2" }, "prefix length"},
		{"network as address", func(f *File) { f.Interface.Address = "10.201.0.0/24" }, "network, not a host"},
		{"loopback address", func(f *File) { f.Interface.Address = "127.0.0.2/32" }, "not a usable unicast"},
		{"port too big", func(f *File) { f.Interface.ListenPort = 70000 }, "listen_port"},
		{"mtu too small", func(f *File) { f.Interface.MTU = 1000 }, "interface.mtu"},
		{"mtu too big", func(f *File) { f.Interface.MTU = 1500 }, "interface.mtu"},
		{"full tunnel", func(f *File) { f.FullTunnel = true }, "full_tunnel is not supported"},
		{"connector role", func(f *File) { f.Roles = []string{"client", "connector"} }, `"connector" cannot be switched on`},
		{"relay role", func(f *File) { f.Roles = []string{"relay"} }, `"relay" cannot be switched on`},
		{"unknown role", func(f *File) { f.Roles = []string{"admin"} }, "unknown role"},
		{"duplicate role", func(f *File) { f.Roles = []string{"client", "client"} }, "listed twice"},
		{"bad peer name", func(f *File) { f.Peers[0].Name = "VM A" }, "name must be"},
		{"duplicate peer name", func(f *File) {
			f.Peers = append(f.Peers, Peer{Name: "vm-a", PublicKey: other, AllowedIPs: []string{"10.201.0.9/32"}})
		}, "used by another peer"},
		{"bad key", func(f *File) { f.Peers[0].PublicKey = "not-a-key" }, "not a valid WireGuard public key"},
		{"zero key", func(f *File) { f.Peers[0].PublicKey = wgtypes.Key{}.String() }, "all zeros"},
		{"our own key", func(f *File) { f.Peers[0].PublicKey = ours.String() }, "this machine's own key"},
		{"duplicate key", func(f *File) {
			f.Peers = append(f.Peers, Peer{Name: "vm-c", PublicKey: f.Peers[0].PublicKey, AllowedIPs: []string{"10.201.0.9/32"}})
		}, "already used by peer"},
		{"no allowed ips", func(f *File) { f.Peers[0].AllowedIPs = nil }, "at least one range"},
		{"default route v4", func(f *File) { f.Peers[0].AllowedIPs = []string{"0.0.0.0/0"} }, "all traffic"},
		{"default route v6", func(f *File) { f.Peers[0].AllowedIPs = []string{"::/0"} }, "all traffic"},
		{"half the internet", func(f *File) { f.Peers[0].AllowedIPs = []string{"0.0.0.0/1"} }, "too broad"},
		{"too broad v6", func(f *File) { f.Peers[0].AllowedIPs = []string{"2000::/8"} }, "too broad"},
		{"not canonical", func(f *File) { f.Peers[0].AllowedIPs = []string{"10.201.0.1/24"} }, "did you mean 10.201.0.0/24"},
		{"loopback range", func(f *File) { f.Peers[0].AllowedIPs = []string{"127.0.0.0/8"} }, "loopback"},
		{"link-local range", func(f *File) { f.Peers[0].AllowedIPs = []string{"169.254.0.0/16"} }, "link-local"},
		{"multicast range", func(f *File) { f.Peers[0].AllowedIPs = []string{"239.1.0.0/16"} }, "multicast"},
		{"mapped v4", func(f *File) { f.Peers[0].AllowedIPs = []string{"::ffff:10.0.0.0/104"} }, "IPv4-mapped"},
		{"garbage range", func(f *File) { f.Peers[0].AllowedIPs = []string{"10.201.0.300/32"} }, "not an address range"},
		{"overlap within peer", func(f *File) { f.Peers[0].AllowedIPs = []string{"10.201.0.0/24", "10.201.0.1/32"} }, "overlap"},
		{"overlap between peers", func(f *File) {
			f.Peers = append(f.Peers, Peer{Name: "vm-c", PublicKey: other, AllowedIPs: []string{"10.201.0.0/24"}})
		}, `overlaps 10.201.0.1/32 of peer "vm-a"`},
		{"endpoint host name", func(f *File) { f.Peers[0].Endpoint = "vm-a.local:51821" }, "host names are not supported"},
		{"endpoint without port", func(f *File) { f.Peers[0].Endpoint = "192.168.252.2" }, "IP address and port"},
		{"endpoint port zero", func(f *File) { f.Peers[0].Endpoint = "192.168.252.2:0" }, "port 0"},
		{"endpoint inside tunnel", func(f *File) {
			f.Peers[0].AllowedIPs = []string{"192.168.252.0/24"}
		}, "loop the tunnel into itself"},
		{"keepalive negative", func(f *File) { f.Peers[0].PersistentKeepaliveSeconds = -1 }, "persistent_keepalive_seconds"},
		{"too many peers", func(f *File) { f.Peers = make([]Peer, MaxPeers+1) }, "more than the current limit"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := good(t)
			tc.change(&f)
			_, err := Validate(f, ours)
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("error = %v, want a ValidationError", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error does not mention %q:\n%v", tc.want, err)
			}
		})
	}
}

func TestEveryProblemIsReported(t *testing.T) {
	f := good(t)
	f.Interface.Name = "BAD"
	f.FullTunnel = true
	f.Peers[0].AllowedIPs = []string{"0.0.0.0/0"}
	_, err := Validate(f, wgtypes.Key{})
	var ve *ValidationError
	if !errors.As(err, &ve) || len(ve.Problems) != 3 {
		t.Fatalf("want 3 problems reported together, got %v", err)
	}
}

func TestPeerWithoutEndpointIsAllowed(t *testing.T) {
	f := good(t)
	f.Peers[0].Endpoint = ""
	f.Peers[0].PersistentKeepaliveSeconds = 0
	d, err := Validate(f, wgtypes.Key{})
	if err != nil {
		t.Fatal(err)
	}
	if d.Peers[0].Endpoint.IsValid() {
		t.Fatal("endpoint should be empty")
	}
}

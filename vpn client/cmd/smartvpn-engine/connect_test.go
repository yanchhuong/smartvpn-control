package main

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"smartvpn/engine/internal/client/cloud"
	"smartvpn/engine/internal/core/trust"
	"smartvpn/engine/internal/core/wgdevice"
	"smartvpn/engine/internal/core/wgdevice/wgfake"
)

// approvedDevice enrolls a device with the mini Cloud, approves it, gives it
// two peers (one reachable, one not) and replaces the system's WireGuard with
// an in-memory one.
func approvedDevice(t *testing.T) (*miniCloud, string, *wgfake.Device, []wgtypes.Key) {
	t.Helper()
	m := newMiniCloud(t)
	keys := filepath.Join(t.TempDir(), "keys")
	if c, o, e := runWithInput("ABCD-EFGH-JKMN\n", "enroll", "-cloud", m.srv.URL, "-name", "laptop-1", "-keys", keys); c != exitOK {
		t.Fatalf("enroll: %d %s %s", c, o, e)
	}
	a, _ := wgtypes.GeneratePrivateKey()
	b, _ := wgtypes.GeneratePrivateKey()
	m.set(func(m *miniCloud) {
		m.status = "APPROVED"
		m.peers = []map[string]any{
			{"deviceId": "00000000-0000-4000-8000-000000000002", "name": "gateway-1", "wireguardPublicKey": a.PublicKey().String(),
				"allowedIps": []string{"100.77.1.2/32"}, "endpoint": "192.0.2.10:51820"},
			{"deviceId": "00000000-0000-4000-8000-000000000003", "name": "laptop-3", "wireguardPublicKey": b.PublicKey().String(),
				"allowedIps": []string{"100.77.1.3/32"}, "endpoint": nil},
		}
	})
	dev := wgfake.New()
	saved := openDevice
	openDevice = func() (wgdevice.Device, error) { return dev, nil }
	t.Cleanup(func() { openDevice = saved })
	return m, keys, dev, []wgtypes.Key{a.PublicKey(), b.PublicKey()}
}

func setClock(t *testing.T, at func() time.Time) {
	saved := clock
	clock = at
	t.Cleanup(func() { clock = saved })
}

func peerOf(t *testing.T, st *wgdevice.State, k wgtypes.Key) wgdevice.Peer {
	t.Helper()
	for _, p := range st.Peers {
		if p.PublicKey == k {
			return p
		}
	}
	t.Fatalf("peer %s is not configured", k)
	return wgdevice.Peer{}
}

func TestConnectBuildsTheTunnelFromTheSignedConfiguration(t *testing.T) {
	m, keys, dev, peers := approvedDevice(t)
	var everything strings.Builder
	runC := func(args ...string) (int, string, string) {
		c, o, e := runCLI(args...)
		everything.WriteString(o + e)
		return c, o, e
	}

	c, o, e := runC("connect", "-keys", keys)
	if c != exitOK || !strings.Contains(o, "sent configuration version 1") || !strings.Contains(o, "verified: the system now matches") {
		t.Fatalf("connect: exit %d\n%s\n%s", c, o, e)
	}
	st := dev.Links["svpn0"]
	if st == nil || !st.Up || len(st.Addresses) != 1 || st.Addresses[0] != netip.MustParsePrefix("100.77.1.1/32") || len(st.Peers) != 2 || len(st.Routes) != 2 {
		t.Fatalf("interface = %+v", st)
	}
	if p := peerOf(t, st, peers[0]); p.PersistentKeepalive != cloud.Keepalive || p.Endpoint.String() != "192.0.2.10:51820" {
		t.Fatalf("reachable peer = %+v", p)
	}
	if p := peerOf(t, st, peers[1]); p.Endpoint.IsValid() || p.PersistentKeepalive != 0 {
		t.Fatalf("unreachable peer = %+v", p)
	}
	if !strings.Contains(o, "laptop-3") || !strings.Contains(o, "UNREACHABLE: neither device has an endpoint") || !strings.Contains(o, "reached at 192.0.2.10:51820") {
		t.Fatalf("connect did not explain the peers: %s", o)
	}
	for _, f := range []string{"keyset.jws", "config.jws"} {
		assertMode(t, filepath.Join(keys, f), 0o600)
	}

	// Again: a newer configuration with the same content changes nothing.
	dev.Calls = nil
	c, o, _ = runC("connect", "-keys", keys)
	if c != exitOK || !strings.Contains(o, "version 2") || !strings.Contains(o, "no changes") || len(dev.Calls) != 0 {
		t.Fatalf("second connect: exit %d, calls %v\n%s", c, dev.Calls, o)
	}

	// Status from the stored configuration, with Cloud's names.
	c, o, _ = runC("status", "-keys", keys)
	if c != exitNotConnected || !strings.Contains(o, "gateway-1 (00000000-0000-4000-8000-000000000002)") ||
		!strings.Contains(o, "waiting-for-handshake") || !strings.Contains(o, "neither device has an endpoint") || !strings.Contains(o, "valid until") {
		t.Fatalf("status: exit %d\n%s", c, o)
	}

	// This device gets an endpoint: it listens on that port, needs no
	// keepalive, and nobody is unreachable any more.
	c, o, e = runC("cloud-endpoint", "-keys", keys, "-set", "198.51.100.4:51820")
	if c != exitOK || m.endpoint == nil || *m.endpoint != "198.51.100.4:51820" || !strings.Contains(o, "Run connect") {
		t.Fatalf("cloud-endpoint -set: exit %d, Cloud has %v\n%s%s", c, m.endpoint, o, e)
	}
	assertMode(t, filepath.Join(keys, "endpoint.json"), 0o600)
	if c, o, _ := runC("cloud-endpoint", "-keys", keys); c != exitOK || !strings.Contains(o, "198.51.100.4:51820") || !strings.Contains(o, "listen port: 51820") {
		t.Fatalf("cloud-endpoint: exit %d, %s", c, o)
	}
	if c, _, e := runC("cloud-endpoint", "-keys", keys, "-set", "100.77.9.9:51820"); c != exitRefused || !strings.Contains(e, "refused by Smart Axus Cloud") || *m.endpoint != "198.51.100.4:51820" {
		t.Fatalf("an endpoint Cloud refuses: exit %d, %s", c, e)
	}
	if c, _, _ := runC("cloud-endpoint", "-keys", keys, "-set", "127.0.0.1:51820"); c != exitUsage {
		t.Fatalf("a loopback endpoint was accepted locally: exit %d", c)
	}
	c, o, _ = runC("connect", "-keys", keys)
	if c != exitOK || dev.Links["svpn0"].ListenPort != 51820 || peerOf(t, dev.Links["svpn0"], peers[0]).PersistentKeepalive != 0 || strings.Contains(o, "UNREACHABLE") {
		t.Fatalf("connect with an endpoint: exit %d\n%s", c, o)
	}

	// Cloud cannot sign: the last verified configuration stays in use.
	m.set(func(m *miniCloud) { m.configErr = "config_signing_unavailable" })
	dev.Calls = nil
	c, o, e = runC("connect", "-keys", keys)
	if c != exitError || !strings.Contains(e, "cloud-busy") || !strings.Contains(o, "Using the configuration verified earlier (version 3)") || len(dev.Calls) != 0 {
		t.Fatalf("Cloud busy: exit %d, calls %v\n%s\n%s", c, dev.Calls, o, e)
	}
	m.set(func(m *miniCloud) { m.configErr = "" })

	// A configuration that fails its checks is refused; nothing new is applied.
	m.set(func(m *miniCloud) {
		m.change = func(cfg map[string]any) {
			cfg["peers"] = []map[string]any{{"deviceId": "00000000-0000-4000-8000-000000000009", "name": "evil", "wireguardPublicKey": peers[0].String(),
				"allowedIps": []string{"0.0.0.0/0"}, "endpoint": nil}}
		}
	})
	dev.Calls = nil
	c, o, e = runC("connect", "-keys", keys)
	if c != exitRefused || !strings.Contains(e, "not an IPv4 address with /32") || !strings.Contains(o, "Using the configuration verified earlier") || len(dev.Calls) != 0 {
		t.Fatalf("bad configuration: exit %d, calls %v\n%s\n%s", c, dev.Calls, o, e)
	}

	// An old configuration replayed is refused (T-04).
	m.set(func(m *miniCloud) {
		m.change = func(cfg map[string]any) { cfg["version"] = 1; cfg["configId"] = "aaaaaaaa-0000-4000-8000-000000000001" }
	})
	if c, _, e := runC("connect", "-keys", keys); c != exitRefused || !strings.Contains(e, "older than version 3") {
		t.Fatalf("replayed old version: exit %d\n%s", c, e)
	}
	m.set(func(m *miniCloud) { m.change = nil })

	// Once the stored configuration has expired and Cloud is unreachable, the
	// tunnel is removed.
	m.set(func(m *miniCloud) { m.configErr = "config_signing_unavailable" })
	setClock(t, func() time.Time { return time.Now().Add(25 * time.Hour) })
	c, o, e = runC("connect", "-keys", keys)
	if c != exitError || !strings.Contains(o, "removed interface svpn0") || !strings.Contains(o, "expired") || dev.Links["svpn0"] != nil {
		t.Fatalf("expired configuration: exit %d\n%s\n%s", c, o, e)
	}
	clock = time.Now
	m.set(func(m *miniCloud) { m.configErr = "" })
	if c, _, _ := runC("connect", "-keys", keys); c != exitOK || dev.Links["svpn0"] == nil {
		t.Fatalf("reconnect: exit %d", c)
	}

	// disconnect removes the tunnel and keeps the configuration.
	if c, o, _ := runC("disconnect"); c != exitOK || dev.Links["svpn0"] != nil || !strings.Contains(o, "configuration stays stored") {
		t.Fatalf("disconnect: exit %d, %s", c, o)
	}
	if c, o, _ := runC("disconnect"); c != exitOK || !strings.Contains(o, "does not exist") {
		t.Fatalf("second disconnect: exit %d, %s", c, o)
	}
	if _, err := os.Stat(filepath.Join(keys, "config.jws")); err != nil {
		t.Fatalf("disconnect removed the stored configuration: %v", err)
	}

	// Revocation removes the tunnel and the stored configuration.
	runC("connect", "-keys", keys)
	m.set(func(m *miniCloud) { m.status = "device_revoked" })
	c, o, e = runC("connect", "-keys", keys)
	if c != exitRefused || !strings.Contains(e, "revoked") || !strings.Contains(o, "removed interface svpn0") || dev.Links["svpn0"] != nil {
		t.Fatalf("revoked: exit %d\n%s\n%s", c, o, e)
	}
	if _, err := os.Stat(filepath.Join(keys, "config.jws")); !os.IsNotExist(err) {
		t.Fatalf("a revoked device kept its configuration: %v", err)
	}
	if c, o, _ := runC("status", "-keys", keys); c != exitNotConnected || !strings.Contains(o, "no configuration") {
		t.Fatalf("status after revocation: exit %d, %s", c, o)
	}

	assertAbsent(t, "command output", everything.String(), secretsIn(t, keys)...)
}

func TestConnectRefusesWithoutARootOrAnApproval(t *testing.T) {
	m, keys, dev, _ := approvedDevice(t)

	saved := rootKeys
	rootKeys = trust.Roots // a test build has no root built in
	c, _, e := runCLI("connect", "-keys", keys)
	rootKeys = saved
	if c != exitRefused || !strings.Contains(e, "no Smart Axus root key") || len(dev.Calls) != 0 || len(m.requests) != 1 {
		t.Fatalf("no root: exit %d, calls %v, requests %v\n%s", c, dev.Calls, m.requests, e)
	}

	m.set(func(m *miniCloud) { m.status = "PENDING" })
	if c, _, e := runCLI("connect", "-keys", keys); c != exitPending || !strings.Contains(e, "waiting-for-approval") || len(dev.Calls) != 0 {
		t.Fatalf("pending: exit %d, calls %v, %s", c, dev.Calls, e)
	}
	if c, o, _ := runCLI("cloud-endpoint", "-keys", keys, "-set", "198.51.100.4:51820"); c != exitPending || m.endpoint != nil {
		t.Fatalf("a pending device's endpoint: exit %d, %s", c, o)
	}
	if _, err := os.Stat(filepath.Join(keys, "endpoint.json")); !os.IsNotExist(err) {
		t.Fatal("an endpoint Cloud did not record was saved")
	}

	// A configuration that cannot be applied on this machine (here: its
	// routes clash with an existing route) removes an older tunnel instead of
	// leaving it up.
	m.set(func(m *miniCloud) { m.status = "APPROVED" })
	if c, _, e := runCLI("connect", "-keys", keys); c != exitOK || dev.Links["svpn0"] == nil {
		t.Fatalf("connect: exit %d, %s", c, e)
	}
	dev.Conflicts = []string{"100.77.1.2/32 overlaps the existing route 100.64.0.0/10 on wwan0"}
	c, o, e := runCLI("connect", "-keys", keys)
	if c != exitRefused || !strings.Contains(e, "overlaps the existing route") || dev.Links["svpn0"] != nil || !strings.Contains(o, "cannot be applied on this machine") {
		t.Fatalf("clashing routes: exit %d, interface %v\n%s\n%s", c, dev.Links["svpn0"], o, e)
	}
	dev.Conflicts = nil
	if c, _, _ := runCLI("cloud-endpoint", "-keys", keys, "-set", "198.51.100.4:51820", "-listen-port", "0"); c != exitUsage || m.endpoint != nil {
		t.Fatalf("an endpoint without a fixed listen port: exit %d, Cloud has %v", c, m.endpoint)
	}

	// Dry run shows what would change and changes nothing.
	dev.Calls = nil
	if c, o, _ := runCLI("connect", "-keys", keys, "-dry-run"); c != exitOK || !strings.Contains(o, "would") || len(dev.Calls) != 0 {
		t.Fatalf("dry run: exit %d, calls %v\n%s", c, dev.Calls, o)
	}

	for _, args := range [][]string{{"connect", "-interface", "Bad Name"}, {"run", "-every", "1s"}, {"cloud-endpoint", "-set", "192.0.2.1:1", "-clear"}, {"disconnect", "extra"}} {
		if c, _, _ := runCLI(args...); c != exitUsage {
			t.Errorf("%v: exit %d, want %d", args, c, exitUsage)
		}
	}
}

func TestRunKeepsTheTunnelInStepAndRemovesItWhenStopping(t *testing.T) {
	m, keys, dev, _ := approvedDevice(t)
	s, err := openSession(keys)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()

	// Stopping removes the tunnel.
	ctx, cancel := context.WithCancel(context.Background())
	var out, errOut bytes.Buffer
	done := make(chan int)
	go func() { done <- runLoop(ctx, s, "svpn0", 10*time.Millisecond, &out, &errOut) }()
	deadline := time.After(5 * time.Second)
	for m.versionNow() < 3 {
		select {
		case <-deadline:
			t.Fatalf("run did not keep asking Cloud\n%s\n%s", out.String(), errOut.String())
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	if code := <-done; code != exitOK || dev.Links["svpn0"] != nil || !strings.Contains(out.String(), "the engine is stopping") {
		t.Fatalf("run stopped with %d, interface %v\n%s", code, dev.Links["svpn0"], out.String())
	}

	// Revocation ends the loop and removes the tunnel.
	m.set(func(m *miniCloud) { m.status = "device_revoked" })
	out.Reset()
	code := runLoop(context.Background(), s, "svpn0", 10*time.Millisecond, &out, &errOut)
	if code != exitRefused || !strings.Contains(out.String(), "Stopping") {
		t.Fatalf("revoked: run returned %d\n%s", code, out.String())
	}
}

func (m *miniCloud) versionNow() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.version
}

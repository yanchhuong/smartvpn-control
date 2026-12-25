package engine

import (
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"smartvpn/engine/internal/core/config"
	"smartvpn/engine/internal/core/secret"
	"smartvpn/engine/internal/core/wgdevice"
	"smartvpn/engine/internal/core/wgdevice/wgfake"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type fixture struct {
	key  secret.PrivateKey
	peer wgtypes.Key
	want config.Desired
}

func setup(t *testing.T) fixture {
	t.Helper()
	key, err := secret.Generate()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Wipe)
	other, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	f := config.File{
		Interface: config.Interface{Name: "svpn0", Address: "10.201.0.2/32"},
		Peers: []config.Peer{{
			Name:                       "vm-a",
			PublicKey:                  other.PublicKey().String(),
			AllowedIPs:                 []string{"10.201.0.1/32", "10.201.1.0/24"},
			Endpoint:                   "192.168.252.2:51821",
			PersistentKeepaliveSeconds: 25,
		}},
	}
	d, err := config.Validate(f, key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return fixture{key: key, peer: other.PublicKey(), want: d}
}

func TestApplyFromNothingThenAgain(t *testing.T) {
	fx := setup(t)
	dev := wgfake.New()

	plan, err := Apply(dev, fx.want, fx.key, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.CreateLink || !plan.SetPrivateKey || !plan.SetUp || len(plan.AddRoutes) != 2 {
		t.Fatalf("first plan is incomplete: %v", plan.Lines())
	}
	st, _ := dev.Read("svpn0")
	if st.PublicKey != fx.key.PublicKey() || len(st.Peers) != 1 || st.Peers[0].PersistentKeepalive != 25*time.Second {
		t.Fatalf("device not configured: %+v", st)
	}

	// S2-03: a second apply changes nothing, so a running tunnel is left alone.
	dev.Calls = nil
	plan, err = Apply(dev, fx.want, fx.key, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Empty() || len(dev.Calls) != 0 {
		t.Fatalf("second apply made changes: plan %v, calls %v", plan.Lines(), dev.Calls)
	}
}

func TestPlanLinesNeverContainThePrivateKey(t *testing.T) {
	fx := setup(t)
	plan := MakePlan(fx.want, wgdevice.State{}, fx.key.PublicKey())
	raw := fx.key.ForDevice()
	defer func() { *raw = wgtypes.Key{} }()
	text := strings.Join(plan.Lines(), "\n")
	if strings.Contains(text, raw.String()) {
		t.Fatal("plan text contains the private key")
	}
}

func TestApplyRepairsDrift(t *testing.T) {
	fx := setup(t)
	dev := wgfake.New()
	if _, err := Apply(dev, fx.want, fx.key, quiet); err != nil {
		t.Fatal(err)
	}
	st := dev.Links["svpn0"]

	// Someone removes a route, adds a stray peer, address and route, and
	// changes the MTU. A non-static route on the link is not the engine's
	// and must be left alone.
	stray, _ := wgtypes.GeneratePrivateKey()
	st.Routes = st.Routes[1:]
	st.Routes = append(st.Routes,
		wgdevice.Route{Dst: netip.MustParsePrefix("10.99.0.0/16"), Static: true},
		wgdevice.Route{Dst: netip.MustParsePrefix("10.98.0.0/16"), Static: false})
	st.Peers = append(st.Peers, wgdevice.Peer{PublicKey: stray.PublicKey()})
	st.Addresses = append(st.Addresses, netip.MustParsePrefix("10.201.0.77/32"))
	st.MTU = 1300

	dev.Calls = nil
	plan, err := Apply(dev, fx.want, fx.key, quiet)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(plan.Lines(), "\n")
	for _, want := range []string{"set MTU to 1420", "remove peer (not in configuration)", "remove address 10.201.0.77/32", "add route 10.201.0.1/32", "remove route 10.99.0.0/16"} {
		if !strings.Contains(text, want) {
			t.Errorf("plan does not %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "10.98.0.0/16") {
		t.Errorf("plan touched a route the engine did not add:\n%s", text)
	}
	if plan.SetPrivateKey {
		t.Error("the private key was set again although it had not changed")
	}
}

func TestApplyAfterLinkWentDown(t *testing.T) {
	fx := setup(t)
	dev := wgfake.New()
	if _, err := Apply(dev, fx.want, fx.key, quiet); err != nil {
		t.Fatal(err)
	}
	// Linux drops IPv4 routes through an interface that goes down.
	dev.Links["svpn0"].Up = false
	dev.Links["svpn0"].Routes = nil
	plan, err := Apply(dev, fx.want, fx.key, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.SetUp || len(plan.AddRoutes) != 2 {
		t.Fatalf("plan = %v", plan.Lines())
	}
}

func TestLearnedEndpointIsKept(t *testing.T) {
	fx := setup(t)
	fx.want.Peers[0].Endpoint = netip.AddrPort{} // the peer connects to us
	dev := wgfake.New()
	if _, err := Apply(dev, fx.want, fx.key, quiet); err != nil {
		t.Fatal(err)
	}
	dev.Links["svpn0"].Peers[0].Endpoint = netip.MustParseAddrPort("192.168.252.3:40000")
	plan, err := Apply(dev, fx.want, fx.key, quiet)
	if err != nil || !plan.Empty() {
		t.Fatalf("a learned endpoint caused changes: %v %v", plan.Lines(), err)
	}
}

func TestChangedKeyIsReloaded(t *testing.T) {
	fx := setup(t)
	dev := wgfake.New()
	if _, err := Apply(dev, fx.want, fx.key, quiet); err != nil {
		t.Fatal(err)
	}
	dev.Links["svpn0"].PublicKey = fx.peer // as if another key were loaded
	plan, err := Apply(dev, fx.want, fx.key, quiet)
	if err != nil || !plan.SetPrivateKey {
		t.Fatalf("a different key on the interface was not replaced: %v %v", plan.Lines(), err)
	}
}

func TestRefusesInterfaceItDoesNotOwn(t *testing.T) {
	fx := setup(t)
	dev := wgfake.New()
	dev.Links["svpn0"] = &wgdevice.State{Exists: true, IsWireGuard: true, Managed: false, Up: true}
	_, err := Apply(dev, fx.want, fx.key, quiet)
	var re *RefusedError
	if !errors.As(err, &re) || !strings.Contains(err.Error(), "not created by the Smart VPN engine") {
		t.Fatalf("error = %v", err)
	}
	if len(dev.Calls) != 0 {
		t.Fatalf("changes were made: %v", dev.Calls)
	}
	if _, err := Down(dev, "svpn0"); !errors.As(err, &re) {
		t.Fatalf("Down on a foreign interface: error = %v", err)
	}
}

func TestRefusesOverlappingRoutes(t *testing.T) {
	fx := setup(t)
	dev := wgfake.New()
	dev.Conflicts = []string{"10.201.1.0/24 overlaps the existing route 10.201.0.0/16 on eth1"}
	_, err := Apply(dev, fx.want, fx.key, quiet)
	var re *RefusedError
	if !errors.As(err, &re) || len(dev.Calls) != 0 {
		t.Fatalf("error = %v, calls = %v", err, dev.Calls)
	}
}

func TestVerifyCatchesWhatDidNotStick(t *testing.T) {
	fx := setup(t)
	dev := wgfake.New()
	dev.DropLastRange = true
	_, err := Apply(dev, fx.want, fx.key, quiet)
	var vf *VerifyError
	if !errors.As(err, &vf) || !strings.Contains(err.Error(), "allowed ranges differ") {
		t.Fatalf("error = %v, want a VerifyError about allowed ranges", err)
	}
}

func TestDown(t *testing.T) {
	fx := setup(t)
	dev := wgfake.New()
	if removed, err := Down(dev, "svpn0"); removed || err != nil {
		t.Fatalf("Down with nothing there = %v, %v", removed, err)
	}
	if _, err := Apply(dev, fx.want, fx.key, quiet); err != nil {
		t.Fatal(err)
	}
	if removed, err := Down(dev, "svpn0"); !removed || err != nil {
		t.Fatalf("Down = %v, %v", removed, err)
	}
	if _, ok := dev.Links["svpn0"]; ok {
		t.Fatal("interface still there")
	}
}

func TestApplyNeedsAKey(t *testing.T) {
	fx := setup(t)
	if _, err := Apply(wgfake.New(), fx.want, secret.PrivateKey{}, quiet); err == nil {
		t.Fatal("Apply without a key succeeded")
	}
}

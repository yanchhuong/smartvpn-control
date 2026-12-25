package engine

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"smartvpn/engine/internal/core/config"
	"smartvpn/engine/internal/core/secret"
	"smartvpn/engine/internal/core/wgdevice"
)

// RefusedError means the system is in a state the engine will not change,
// such as an interface it does not own or a range that clashes with an
// existing route. Nothing was changed.
type RefusedError struct {
	Problems []string
}

func (e *RefusedError) Error() string {
	return "refused, nothing was changed:\n  - " + strings.Join(e.Problems, "\n  - ")
}

// VerifyError means the changes were made but reading the system back did
// not match the configuration.
type VerifyError struct {
	Remaining []string
}

func (e *VerifyError) Error() string {
	return "the system does not match the configuration after applying it; still different:\n  - " + strings.Join(e.Remaining, "\n  - ")
}

// Prepare reads the system, refuses unsafe situations and returns the plan.
func Prepare(dev wgdevice.Device, d config.Desired, ourPublic wgtypes.Key) (Plan, error) {
	name := d.Interface.Name
	st, err := dev.Read(name)
	if err != nil {
		return Plan{}, err
	}
	var problems []string
	if st.Exists && !st.Managed {
		problems = append(problems, fmt.Sprintf(
			"interface %s already exists and was not created by the Smart VPN engine (for example, wg-quick made it); the engine will not take it over, so choose another interface.name", name))
	}
	conflicts, err := dev.ConflictingRoutes(name, d.AllowedPrefixes())
	if err != nil {
		return Plan{}, err
	}
	for _, c := range conflicts {
		problems = append(problems, "allowed range "+c+"; overlapping ranges need an explicit renumbering or NAT plan first")
	}
	if len(problems) > 0 {
		return Plan{}, &RefusedError{Problems: problems}
	}
	return MakePlan(d, st, ourPublic), nil
}

// Apply makes the system match the configuration and verifies the result.
// It returns the plan that was carried out; an empty plan means nothing
// needed changing.
func Apply(dev wgdevice.Device, d config.Desired, key secret.PrivateKey, log *slog.Logger) (Plan, error) {
	if key.IsZero() {
		return Plan{}, fmt.Errorf("no private key loaded")
	}
	plan, err := Prepare(dev, d, key.PublicKey())
	if err != nil || plan.Empty() {
		return plan, err
	}
	if err := execute(dev, d, plan, key, log); err != nil {
		return plan, err
	}
	st, err := dev.Read(d.Interface.Name)
	if err != nil {
		return plan, fmt.Errorf("read back after applying: %w", err)
	}
	if left := MakePlan(d, st, key.PublicKey()); !left.Empty() {
		return plan, &VerifyError{Remaining: left.Lines()}
	}
	return plan, nil
}

func execute(dev wgdevice.Device, d config.Desired, p Plan, key secret.PrivateKey, log *slog.Logger) error {
	name := p.Interface
	step := func(what string, err error) error {
		if err != nil {
			log.Error("step failed", "step", what, "interface", name, "error", err)
			return err
		}
		log.Info("done", "step", what, "interface", name)
		return nil
	}

	if p.CreateLink {
		if err := step("create interface", dev.CreateLink(name, d.Interface.MTU)); err != nil {
			return err
		}
	}
	if p.SetMTU != 0 {
		if err := step(fmt.Sprintf("set MTU %d", p.SetMTU), dev.SetMTU(name, p.SetMTU)); err != nil {
			return err
		}
	}
	if cfg, changed := p.wireGuardConfig(); changed {
		var raw *wgtypes.Key
		if p.SetPrivateKey {
			raw = key.ForDevice()
			cfg.PrivateKey = raw
		}
		err := dev.ConfigureWireGuard(name, cfg)
		if raw != nil {
			*raw = wgtypes.Key{}
		}
		if err := step(fmt.Sprintf("configure WireGuard (%d peer changes)", len(p.Peers)), err); err != nil {
			return err
		}
	}
	for _, a := range p.DelAddresses {
		if err := step("remove address "+a.String(), dev.RemoveAddress(name, a)); err != nil {
			return err
		}
	}
	for _, a := range p.AddAddresses {
		if err := step("add address "+a.String(), dev.AddAddress(name, a)); err != nil {
			return err
		}
	}
	// Routes can only be added once the interface is up.
	if p.SetUp {
		if err := step("bring up", dev.SetUp(name)); err != nil {
			return err
		}
	}
	for _, r := range p.DelRoutes {
		if err := step("remove route "+r.String(), dev.RemoveRoute(name, r)); err != nil {
			return err
		}
	}
	for _, r := range p.AddRoutes {
		if err := step("add route "+r.String(), dev.AddRoute(name, r)); err != nil {
			return err
		}
	}
	return nil
}

// Down removes the engine's interface, which also removes its addresses and
// routes. It reports false if there was nothing to remove.
func Down(dev wgdevice.Device, name string) (bool, error) {
	st, err := dev.Read(name)
	if err != nil {
		return false, err
	}
	if !st.Exists {
		return false, nil
	}
	if !st.Managed {
		return false, &RefusedError{Problems: []string{fmt.Sprintf("interface %s was not created by the Smart VPN engine; the engine will not remove it", name)}}
	}
	return true, dev.DeleteLink(name)
}

func toIPNets(ps []netip.Prefix) []net.IPNet {
	out := make([]net.IPNet, 0, len(ps))
	for _, p := range ps {
		out = append(out, net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())})
	}
	return out
}

func udpAddr(ap netip.AddrPort) *net.UDPAddr {
	return net.UDPAddrFromAddrPort(ap)
}

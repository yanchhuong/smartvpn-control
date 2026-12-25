package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"smartvpn/engine/internal/client/cloud"
	"smartvpn/engine/internal/core/config"
	"smartvpn/engine/internal/core/engine"
	"smartvpn/engine/internal/core/secret"
	"smartvpn/engine/internal/core/status"
	"smartvpn/engine/internal/core/trust"
	"smartvpn/engine/internal/core/wgdevice"
)

// Seams for tests: the system's WireGuard device, the built-in root keys and
// the clock.
var (
	openDevice = wgdevice.Open
	rootKeys   = trust.Roots
	clock      = time.Now
)

// session is what the Cloud tunnel commands load from the key folder.
type session struct {
	store  secret.FileStore
	client *cloud.Client
	enr    cloud.Enrollment
	id     secret.IdentityKey
	wg     secret.PrivateKey
	roots  []ed25519.PublicKey
	local  cloud.LocalEndpoint
}

func openSession(keys string) (*session, error) {
	roots, err := rootKeys()
	if err != nil {
		return nil, err
	}
	client, e, id, err := resume(keys)
	if err != nil {
		return nil, err
	}
	store := secret.FileStore{Dir: keys}
	wg, err := store.Load()
	if err != nil {
		id.Wipe()
		return nil, err
	}
	local, err := cloud.LoadLocalEndpoint(store, secret.ErrNotFound)
	if err != nil {
		id.Wipe()
		wg.Wipe()
		return nil, err
	}
	return &session{store: store, client: client, enr: e, id: id, wg: wg, roots: roots, local: local}, nil
}

func (s *session) close() {
	s.id.Wipe()
	s.wg.Wipe()
}

func (s *session) verifier(held cloud.Held) cloud.Verifier {
	return cloud.Verifier{Roots: s.roots, Enrollment: s.enr, WireGuard: s.wg.PublicKey(), Held: held}
}

// loadHeld reads what this device verified before and prints why anything
// stored was set aside.
func (s *session) loadHeld(stderr io.Writer) (cloud.Held, error) {
	held, notes, err := cloud.LoadHeld(s.store, secret.ErrNotFound, s.verifier(cloud.Held{}), clock())
	for _, n := range notes {
		fmt.Fprintln(stderr, "note:", n)
	}
	return held, err
}

// stillValid checks a stored configuration again, with every time check, so
// it can be used while Cloud gives no configuration.
func (s *session) stillValid(held cloud.Held, now time.Time) (*cloud.Verified, error) {
	if held.Config == nil {
		return nil, nil
	}
	v, err := s.verifier(cloud.Held{}).Verify(cloud.ConfigAnswer{KeySet: held.Config.KeySet.Raw, Config: held.Config.Raw}, now)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// outcome is the result of one connect attempt.
type outcome struct {
	code    int
	final   bool      // only a person can change this (revoked, rejected, not recognized)
	expires time.Time // when the configuration in use expires; zero if none is in use
}

// decision is what connectOnce does with the tunnel.
type decision struct {
	use      *cloud.Verified // apply this configuration
	teardown string          // or remove the tunnel, for this reason
	code     int             // exit code, even when use is applied
	final    bool
}

// decide fetches the configuration from Cloud and chooses what to do. It
// fails closed: a configuration is used only after every check, a stored one
// only until it expires, and an answer that the device is revoked, rejected,
// unknown or suspended removes the tunnel.
func decide(ctx context.Context, s *session, stdout, stderr io.Writer) decision {
	now := clock()
	held, err := s.loadHeld(stderr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return decision{code: exitError}
	}
	ans, err := s.client.Config(ctx)
	if err == nil {
		v, err := s.verifier(held).Verify(ans, now)
		if err == nil {
			if err := cloud.SaveVerified(s.store, v); err != nil {
				fmt.Fprintln(stderr, "error: the configuration is valid but could not be stored, so it is not used:", err)
				return decision{code: exitError}
			}
			fmt.Fprintf(stdout, "Smart Axus Cloud sent configuration version %d; its signature and content were checked.\n", v.Config.Version)
			return decision{use: &v, code: exitOK}
		}
		fmt.Fprintln(stderr, "refused:", err)
		return fallBack(s, held, now, exitRefused, stdout, stderr)
	}

	state, why := cloud.Classify(cloud.DeviceStatus{}, err)
	printState(stderr, state, why)
	switch state {
	case cloud.StateRevoked, cloud.StateRejected, cloud.StateNotRecognized, cloud.StateTenantSuspended:
		if err := cloud.ForgetConfig(s.store); err != nil {
			fmt.Fprintln(stderr, "error: could not delete the stored configuration:", err)
		}
		return decision{teardown: "Smart Axus Cloud says this device is " + string(state), code: exitRefused, final: state != cloud.StateTenantSuspended}
	case cloud.StateWaiting:
		return decision{code: exitPending}
	}
	return fallBack(s, held, now, exitFor(state), stdout, stderr)
}

// fallBack keeps the tunnel on the last configuration this device verified,
// until that configuration expires, when Cloud gave no usable configuration.
// Nothing new is applied.
func fallBack(s *session, held cloud.Held, now time.Time, code int, stdout, stderr io.Writer) decision {
	if held.Config == nil {
		fmt.Fprintln(stderr, "There is no earlier configuration to fall back on; the tunnel is not changed.")
		return decision{code: code}
	}
	v, err := s.stillValid(held, now)
	if err != nil {
		return decision{teardown: fmt.Sprintf("the last configuration (version %d) can no longer be used: %v", held.Config.Config.Version, err), code: code}
	}
	fmt.Fprintf(stdout, "Using the configuration verified earlier (version %d), valid until %s.\n", v.Config.Version, localTime(v.Config.ExpiresAt))
	return decision{use: v, code: code}
}

// connectOnce fetches, checks and applies the configuration once.
func connectOnce(ctx context.Context, s *session, iface string, dry bool, stdout, stderr io.Writer, log *slog.Logger) outcome {
	// The endpoint may have been changed with cloud-endpoint since the last
	// round of run.
	local, err := cloud.LoadLocalEndpoint(s.store, secret.ErrNotFound)
	if err != nil {
		return outcome{code: fail(stderr, err)}
	}
	s.local = local
	d := decide(ctx, s, stdout, stderr)
	switch {
	case d.teardown != "":
		if dry {
			fmt.Fprintf(stdout, "would remove interface %s: %s\n", iface, d.teardown)
			return outcome{code: d.code, final: d.final}
		}
		if code := removeTunnel(iface, d.teardown, stdout, stderr); code != exitOK {
			return outcome{code: code, final: d.final}
		}
		return outcome{code: d.code, final: d.final}
	case d.use == nil:
		return outcome{code: d.code, final: d.final}
	}

	v := *d.use
	// A configuration that cannot be applied here must not leave an older
	// tunnel running: that one is no longer what Cloud allows (it may still
	// list a peer that has since been revoked).
	const cannot = "the current configuration cannot be applied on this machine, so an older tunnel must not stay up"
	desired, err := config.Validate(cloud.TunnelFile(v, iface, s.local), s.wg.PublicKey())
	if err != nil {
		fmt.Fprintln(stderr, "error: the configuration passed Cloud's checks but not this machine's tunnel checks:", err)
		if !dry {
			removeTunnel(iface, cannot, stdout, stderr)
		}
		return outcome{code: exitRefused}
	}
	dev, err := openDevice()
	if err != nil {
		return outcome{code: fail(stderr, err)}
	}
	defer dev.Close()
	if dry {
		plan, err := engine.Prepare(dev, desired, s.wg.PublicKey())
		if err != nil {
			return outcome{code: fail(stderr, err)}
		}
		printPlan(stdout, plan, "would")
		printTunnel(stdout, v, iface, s.local)
		return outcome{code: d.code, expires: v.Config.ExpiresAt}
	}
	plan, err := engine.Apply(dev, desired, s.wg, log)
	reportApply(stdout, plan, err)
	if err != nil {
		code := fail(stderr, err)
		var re *engine.RefusedError
		if errors.As(err, &re) {
			removeTunnel(iface, cannot, stdout, stderr)
		}
		return outcome{code: code}
	}
	printTunnel(stdout, v, iface, s.local)
	return outcome{code: d.code, expires: v.Config.ExpiresAt}
}

func removeTunnel(iface, why string, stdout, stderr io.Writer) int {
	dev, err := openDevice()
	if err != nil {
		return fail(stderr, err)
	}
	defer dev.Close()
	removed, err := engine.Down(dev, iface)
	if err != nil {
		return fail(stderr, err)
	}
	if removed {
		fmt.Fprintf(stdout, "removed interface %s and its routes, because %s\n", iface, why)
	} else {
		fmt.Fprintf(stdout, "interface %s does not exist; nothing to remove (%s)\n", iface, why)
	}
	return exitOK
}

func printTunnel(w io.Writer, v cloud.Verified, iface string, local cloud.LocalEndpoint) {
	fmt.Fprintf(w, "tunnel %s: address %s, %d peer(s); configuration version %d, valid until %s\n",
		iface, v.Config.Address, len(v.Config.Peers), v.Config.Version, localTime(v.Config.ExpiresAt))
	if local.Endpoint != "" {
		fmt.Fprintf(w, "  this device can be reached at %s (listening on UDP %d)\n", local.Endpoint, local.ListenPort)
	} else {
		fmt.Fprintln(w, "  this device has no endpoint: it only connects out")
	}
	for _, p := range v.Config.Peers {
		reach := "connects to this device"
		if p.Endpoint != nil {
			reach = "reached at " + *p.Endpoint
		} else if local.Endpoint == "" {
			reach = "UNREACHABLE: neither device has an endpoint, so no connection is tried; an administrator has to give one of them an endpoint"
		}
		fmt.Fprintf(w, "  - %s (%s) %s: %s\n", p.Name, p.DeviceID, strings.Join(p.AllowedIPs, ", "), reach)
	}
	if !trust.Release {
		fmt.Fprintln(w, "note: development build; it trusts the development root key it was built with")
	}
}

func localTime(t time.Time) string { return t.Local().Format("2006-01-02 15:04 MST") }

func interfaceFlag(f *flag.FlagSet) *string {
	return f.String("interface", cloud.DefaultInterface, "WireGuard interface for the tunnel from Smart Axus Cloud")
}

func checkInterface(name string, stderr io.Writer) bool {
	if !config.ValidInterfaceName(name) {
		fmt.Fprintf(stderr, "-interface %q must be 1-15 characters: a lower-case letter, then letters or digits\n", name)
		return false
	}
	return true
}

func cmdConnect(args []string, stdout, stderr io.Writer) int {
	f := newFlags("connect", stderr)
	keys := f.String("keys", secret.DefaultDir, "key store folder")
	iface := interfaceFlag(f)
	dry := f.Bool("dry-run", false, "check the configuration and show the changes without making them")
	if err := f.Parse(args); err != nil {
		return exitUsage
	}
	if f.NArg() > 0 || !checkInterface(*iface, stderr) {
		return exitUsage
	}
	s, err := openSession(*keys)
	if err != nil {
		return fail(stderr, err)
	}
	defer s.close()
	ctx, stop := signalContext()
	defer stop()
	return connectOnce(ctx, s, *iface, *dry, stdout, stderr, slog.New(slog.NewTextHandler(stderr, nil))).code
}

func cmdDisconnect(args []string, stdout, stderr io.Writer) int {
	f := newFlags("disconnect", stderr)
	iface := interfaceFlag(f)
	if err := f.Parse(args); err != nil {
		return exitUsage
	}
	if f.NArg() > 0 || !checkInterface(*iface, stderr) {
		return exitUsage
	}
	code := removeTunnel(*iface, "you asked to disconnect", stdout, stderr)
	if code == exitOK {
		fmt.Fprintln(stdout, "The configuration stays stored; connect brings the tunnel back while it is valid.")
	}
	return code
}

// runEvery is how often run asks Cloud for the configuration.
var runEvery = 5 * time.Minute

func cmdRun(args []string, stdout, stderr io.Writer) int {
	f := newFlags("run", stderr)
	keys := f.String("keys", secret.DefaultDir, "key store folder")
	iface := interfaceFlag(f)
	every := f.Duration("every", runEvery, "how often to ask Smart Axus Cloud for the configuration (1m to 1h)")
	if err := f.Parse(args); err != nil {
		return exitUsage
	}
	if f.NArg() > 0 || !checkInterface(*iface, stderr) || *every < time.Minute || *every > time.Hour {
		f.Usage()
		return exitUsage
	}
	s, err := openSession(*keys)
	if err != nil {
		return fail(stderr, err)
	}
	defer s.close()
	ctx, stop := signalContext()
	defer stop()
	return runLoop(ctx, s, *iface, *every, stdout, stderr)
}

// runLoop keeps the tunnel matched to Cloud's configuration: it asks Cloud
// every interval, and also when the configuration in use expires, so an
// expired configuration is removed even while Cloud cannot be reached. When
// it stops (SIGTERM, Ctrl-C) it removes the tunnel, because nobody would
// enforce expiry or revocation once the engine is gone.
func runLoop(ctx context.Context, s *session, iface string, every time.Duration, stdout, stderr io.Writer) int {
	log := slog.New(slog.NewTextHandler(stderr, nil))
	fmt.Fprintf(stdout, "keeping %s matched to Smart Axus Cloud's configuration, checking every %s (Ctrl-C stops and removes the tunnel)\n", iface, every)
	for {
		fmt.Fprintf(stdout, "--- %s\n", clock().Local().Format("2006-01-02 15:04:05"))
		out := connectOnce(ctx, s, iface, false, stdout, stderr, log)
		if out.final {
			fmt.Fprintln(stdout, "Stopping: only an administrator, or enrolling again, can change this.")
			return out.code
		}
		wait := every
		if !out.expires.IsZero() {
			if until := out.expires.Sub(clock()); until < wait {
				wait = max(until, time.Second)
			}
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			removeTunnel(iface, "the engine is stopping", stdout, stderr)
			return exitOK
		case <-t.C:
		}
	}
}

func cmdCloudEndpoint(args []string, stdout, stderr io.Writer) int {
	f := newFlags("cloud-endpoint", stderr)
	keys := f.String("keys", secret.DefaultDir, "key store folder")
	set := f.String("set", "", "IP:PORT where other devices can reach this one; reported to Smart Axus Cloud")
	clearIt := f.Bool("clear", false, "report that this device cannot be reached (it only connects out)")
	port := f.Int("listen-port", -1, "local UDP port for WireGuard (default: the port of -set, or any port with -clear)")
	f.Usage = func() {
		fmt.Fprintln(stderr, "Usage: smartvpn-engine cloud-endpoint [-set IP:PORT [-listen-port N] | -clear] [-keys DIR]\n\nWithout -set or -clear, shows the current setting. Run connect afterwards to apply a new listen port.")
		f.PrintDefaults()
	}
	if err := f.Parse(args); err != nil {
		return exitUsage
	}
	if f.NArg() > 0 || (*set != "" && *clearIt) || (*port != -1 && *set == "" && !*clearIt) || *port < -1 || *port > 65535 {
		f.Usage()
		return exitUsage
	}
	store := secret.FileStore{Dir: *keys}
	current, err := cloud.LoadLocalEndpoint(store, secret.ErrNotFound)
	if err != nil {
		return fail(stderr, err)
	}
	if *set == "" && !*clearIt {
		if current.Endpoint == "" {
			fmt.Fprintln(stdout, "endpoint: none (this device only connects out)")
		} else {
			fmt.Fprintf(stdout, "endpoint: %s\n", current.Endpoint)
		}
		fmt.Fprintf(stdout, "listen port: %s\n", map[bool]string{true: "any", false: fmt.Sprint(current.ListenPort)}[current.ListenPort == 0])
		return exitOK
	}

	next := cloud.LocalEndpoint{}
	if *set != "" {
		ap, err := cloud.ParseEndpoint(*set)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return exitUsage
		}
		next = cloud.LocalEndpoint{Endpoint: ap.String(), ListenPort: int(ap.Port())}
	}
	if *port != -1 {
		next.ListenPort = *port
	}
	if err := next.Check(); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitUsage
	}
	client, _, id, err := resume(*keys)
	if err != nil {
		return fail(stderr, err)
	}
	defer id.Wipe()
	ctx, stop := signalContext()
	defer stop()
	if err := client.ReportEndpoint(ctx, next.Endpoint); err != nil {
		var ae *cloud.APIError
		if errors.As(err, &ae) && ae.Code == "invalid_endpoint" {
			fmt.Fprintf(stderr, "refused by Smart Axus Cloud: %s\nNothing was changed.\n", ae.Message)
			return exitRefused
		}
		state, why := cloud.Classify(cloud.DeviceStatus{}, err)
		printState(stderr, state, why)
		fmt.Fprintln(stderr, "Nothing was changed.")
		return exitFor(state)
	}
	if err := cloud.SaveLocalEndpoint(store, next); err != nil {
		fmt.Fprintf(stderr, "Smart Axus Cloud recorded the endpoint, but it could not be saved here: %v\nRun the same command again.\n", err)
		return exitError
	}
	if next.Endpoint == "" {
		fmt.Fprintln(stdout, "Smart Axus Cloud now records that this device cannot be reached; it only connects out.")
	} else {
		fmt.Fprintf(stdout, "Smart Axus Cloud now gives %s to this device's peers.\n", next.Endpoint)
		fmt.Fprintln(stdout, "Make sure that UDP port is open (and forwarded, behind a router) to this machine.")
	}
	if next.ListenPort != current.ListenPort {
		fmt.Fprintln(stdout, "Run connect to apply the new listen port.")
	}
	return exitOK
}

// cloudStatusReport shows the tunnel built from the stored configuration,
// without asking Cloud.
func cloudStatusReport(keys, iface string, asJSON bool, stdout, stderr io.Writer) int {
	roots, err := rootKeys()
	if err != nil {
		return fail(stderr, err)
	}
	store := secret.FileStore{Dir: keys}
	id, err := store.LoadIdentity()
	if errors.Is(err, secret.ErrIdentityNotFound) {
		return fail(stderr, cloud.ErrNotEnrolled)
	} else if err != nil {
		return fail(stderr, err)
	}
	e, err := cloud.LoadEnrollment(store, secret.ErrNotFound, id.PublicKey())
	id.Wipe()
	if err != nil {
		return fail(stderr, err)
	}
	wg, err := store.Load()
	if err != nil {
		return fail(stderr, err)
	}
	pub := wg.PublicKey()
	wg.Wipe()
	local, err := cloud.LoadLocalEndpoint(store, secret.ErrNotFound)
	if err != nil {
		return fail(stderr, err)
	}
	v := cloud.Verifier{Roots: roots, Enrollment: e, WireGuard: pub}
	held, notes, err := cloud.LoadHeld(store, secret.ErrNotFound, v, clock())
	for _, n := range notes {
		fmt.Fprintln(stderr, "note:", n)
	}
	if err != nil {
		return fail(stderr, err)
	}
	if held.Config == nil {
		fmt.Fprintln(stdout, "no configuration from Smart Axus Cloud yet: run connect")
		return exitNotConnected
	}
	desired, err := config.Validate(cloud.TunnelFile(*held.Config, iface, local), pub)
	if err != nil {
		return fail(stderr, err)
	}
	dev, err := openDevice()
	if err != nil {
		return fail(stderr, err)
	}
	defer dev.Close()
	now := clock()
	rep, err := status.Collect(dev, desired, now)
	if err != nil {
		return fail(stderr, err)
	}
	expired := !held.Config.Valid(now)
	names := map[string]string{}
	for _, p := range held.Config.Config.Peers {
		names[p.DeviceID] = p.Name
	}
	for _, p := range cloud.Unreachable(*held.Config, local) {
		for i := range rep.Peers {
			if rep.Peers[i].Name == p.DeviceID && rep.Peers[i].State != status.Connected {
				rep.Peers[i].Detail = "neither device has an endpoint, so no connection is tried; an administrator has to give one of them an endpoint"
			}
		}
	}
	if expired {
		rep.Connected = false
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(struct {
			status.Report
			ConfigVersion int64     `json:"config_version"`
			ExpiresAt     time.Time `json:"config_expires_at"`
			Expired       bool      `json:"config_expired"`
		}{rep, held.Config.Config.Version, held.Config.Config.ExpiresAt.UTC(), expired})
	} else {
		printStatus(stdout, rep, names)
		if expired {
			fmt.Fprintf(stdout, "configuration version %d EXPIRED at %s: the tunnel must not be used; run connect\n", held.Config.Config.Version, localTime(held.Config.Config.ExpiresAt))
		} else {
			fmt.Fprintf(stdout, "configuration version %d, valid until %s\n", held.Config.Config.Version, localTime(held.Config.Config.ExpiresAt))
		}
	}
	if !rep.Connected {
		return exitNotConnected
	}
	return exitOK
}

// printStatus shows a status report; names maps a peer's configured name to
// the name people know it by.
func printStatus(w io.Writer, rep status.Report, names map[string]string) {
	overall := "connected"
	if !rep.Connected {
		overall = "not connected"
	}
	fmt.Fprintf(w, "interface %s: %s\n", rep.Interface, overall)
	for _, p := range rep.Peers {
		label := p.Name
		if n, ok := names[p.Name]; ok {
			label = fmt.Sprintf("%s (%s)", n, p.Name)
		}
		fmt.Fprintf(w, "  peer %s (%s…): %s\n      %s\n", label, p.PublicKey[:8], p.State, p.Detail)
		var extra []string
		if p.Endpoint != "" {
			extra = append(extra, "endpoint "+p.Endpoint)
		}
		if p.ReceiveBytes+p.TransmitBytes > 0 {
			extra = append(extra, fmt.Sprintf("received %d B, sent %d B", p.ReceiveBytes, p.TransmitBytes))
		}
		if len(extra) > 0 {
			fmt.Fprintf(w, "      %s\n", strings.Join(extra, ", "))
		}
	}
}

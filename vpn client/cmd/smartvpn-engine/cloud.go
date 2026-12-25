package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"smartvpn/engine/internal/client/cloud"
	"smartvpn/engine/internal/core/secret"
)

// pollInterval is how often cloud-status -wait asks Cloud. Tests shorten it.
var pollInterval = 10 * time.Second

// exitFor gives the exit code for a state from Cloud.
func exitFor(s cloud.State) int {
	switch s {
	case cloud.StateApproved:
		return exitOK
	case cloud.StateWaiting:
		return exitPending
	case cloud.StateRejected, cloud.StateRevoked, cloud.StateTenantSuspended, cloud.StateNotRecognized,
		cloud.StateCodeRefused, cloud.StateAlreadyEnrolled:
		return exitRefused
	}
	return exitError
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func defaultDeviceName() string {
	if h, err := os.Hostname(); err == nil && cloud.ValidDeviceName(h) {
		return h
	}
	return ""
}

// readCode reads the enrollment code from standard input. It is never taken
// from the command line, where other users of this machine can see it in the
// process list, and never written to output or a log. Typed at a terminal it
// is not shown on the screen, so it is not left in the terminal's scrollback
// or seen over a shoulder; from a pipe (scripts, tests) it is one line.
func readCode(stdin io.Reader, stderr io.Writer) (string, error) {
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		return readHiddenCode(int(f.Fd()), stderr)
	}
	return codeLine(stdin)
}

// readHiddenCode reads the code from a terminal with echo off.
func readHiddenCode(fd int, stderr io.Writer) (string, error) {
	fmt.Fprint(stderr, "Enrollment code (from your administrator; it is not shown as you type): ")
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(stderr)
	if err != nil {
		return "", fmt.Errorf("read the enrollment code: %w", err)
	}
	return codeLine(bytes.NewReader(b))
}

// codeLine takes the first line, at most 256 bytes, without surrounding space.
func codeLine(stdin io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(stdin, 256)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read the enrollment code: %w", err)
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return "", errors.New("no enrollment code given; type it, or send it on standard input")
	}
	return line, nil
}

func loadOrCreateKeys(store secret.FileStore, stdout io.Writer) (secret.PrivateKey, secret.IdentityKey, error) {
	wg, err := store.Load()
	if errors.Is(err, secret.ErrNotFound) {
		wg, err = store.Create()
		if err == nil {
			fmt.Fprintf(stdout, "created this machine's WireGuard key pair\n")
		}
	}
	if err != nil {
		return secret.PrivateKey{}, secret.IdentityKey{}, err
	}
	id, err := store.LoadIdentity()
	if errors.Is(err, secret.ErrIdentityNotFound) {
		id, err = store.CreateIdentity()
		if err == nil {
			fmt.Fprintf(stdout, "created this machine's identity key pair\n")
		}
	}
	if err != nil {
		wg.Wipe()
		return secret.PrivateKey{}, secret.IdentityKey{}, err
	}
	return wg, id, nil
}

func cmdEnroll(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	f := newFlags("enroll", stderr)
	cloudURL := f.String("cloud", "", "Smart Axus Cloud address, such as https://cloud.example.com (required)")
	name := f.String("name", defaultDeviceName(), "this device's name, as administrators will see it")
	keys := f.String("keys", secret.DefaultDir, "key store folder")
	f.Usage = func() {
		fmt.Fprintln(stderr, "Usage: smartvpn-engine enroll -cloud URL [-name NAME] [-keys DIR] < code\n\nThe enrollment code is read from standard input, never from the command line.\nThe keys are created here if they do not exist yet; only their public halves are sent.")
		f.PrintDefaults()
	}
	if err := f.Parse(args); err != nil {
		return exitUsage
	}
	if f.NArg() > 0 {
		// Do not repeat the arguments: one of them may be the code.
		fmt.Fprintln(stderr, "enroll takes no arguments: give the enrollment code on standard input, never on the command line, where other users can see it")
		return exitUsage
	}
	if *cloudURL == "" {
		fmt.Fprintln(stderr, "enroll needs -cloud, the Smart Axus Cloud address")
		return exitUsage
	}
	base, insecure, err := cloud.ParseBaseURL(*cloudURL)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitUsage
	}
	if !cloud.ValidDeviceName(*name) {
		fmt.Fprintln(stderr, "give -name: 1 to 63 letters, digits, spaces, dots, dashes or underscores, starting with a letter or digit")
		return exitUsage
	}
	store := secret.FileStore{Dir: *keys}

	if e, err := cloud.LoadEnrollment(store, secret.ErrNotFound, nil); err == nil {
		fmt.Fprintf(stderr, "refused: this machine is already enrolled with %s as device %s (tenant %s).\nEnrolling again needs a new device identity, which is not part of this tool yet.\n", e.CloudURL, e.DeviceID, e.TenantID)
		return exitRefused
	} else if !errors.Is(err, cloud.ErrNotEnrolled) {
		return fail(stderr, err)
	}

	code, err := readCode(stdin, stderr)
	if err != nil {
		return fail(stderr, err)
	}
	code, err = cloud.NormalizeCode(code)
	if err != nil {
		fmt.Fprintln(stderr, "refused:", err)
		return exitRefused
	}

	wg, id, err := loadOrCreateKeys(store, stdout)
	if err != nil {
		return fail(stderr, err)
	}
	defer wg.Wipe()
	defer id.Wipe()
	if insecure {
		fmt.Fprintln(stderr, "warning: plain HTTP to this machine's loopback address; use this only for development")
	}
	ctx, stop := signalContext()
	defer stop()
	client := &cloud.Client{BaseURL: base, Signer: id}
	res, err := client.Enroll(ctx, code, *name, wg.PublicKey())
	e := cloud.Enrollment{CloudURL: base.String(), DeviceName: *name, IdentityKeyID: cloud.KeyID(id.PublicKey()), EnrolledAt: time.Now().UTC().Truncate(time.Second)}
	status := cloud.DeviceStatus{Status: cloud.StatusPending}
	restored := false
	if err != nil {
		state, why := cloud.Classify(cloud.DeviceStatus{}, err)
		if state != cloud.StateAlreadyEnrolled {
			printState(stderr, state, why)
			return exitFor(state)
		}
		// The identity is registered with Cloud, but this machine has no
		// record of it: the record was lost, or saving it failed last time.
		// A signed request tells which device this is. The code was not used.
		status, err = client.Status(ctx)
		if err != nil {
			state, why := cloud.Classify(cloud.DeviceStatus{}, err)
			printState(stderr, state, why)
			return exitFor(state)
		}
		res = cloud.Enrolled{DeviceID: status.DeviceID, TenantID: status.TenantID, Status: status.Status, IdentityKeyID: e.IdentityKeyID}
		restored = true
	}
	e.DeviceID, e.TenantID = res.DeviceID, res.TenantID
	if err := cloud.SaveEnrollment(store, e); err != nil {
		fmt.Fprintf(stderr, "Smart Axus Cloud registered this machine as device %s, but its record could not be saved here: %v\nFix that, then run enroll again with a new code: the record will be restored from Cloud, and the new code will not be used up.\n", res.DeviceID, err)
		return exitError
	}

	if restored {
		fmt.Fprintln(stdout, "This machine's identity was already registered with Smart Axus Cloud; its enrollment record has been restored. The code was not used.")
	} else {
		fmt.Fprintln(stdout, "Smart Axus Cloud accepted the enrollment request.")
	}
	fmt.Fprintf(stdout, "  device:               %s (ID %s)\n  tenant ID:            %s\n  identity key ID:      %s\n  WireGuard public key: %s\n",
		e.DeviceName, e.DeviceID, e.TenantID, e.IdentityKeyID, wg.PublicKey())
	fmt.Fprintf(stdout, "Only public keys were sent; the private keys stay in %s.\n", *keys)
	if !restored {
		if code := adoptEnrollmentKeySet(store, e, wg.PublicKey(), res.KeySet, stdout, stderr); code != exitOK {
			return code
		}
	}
	state, why := cloud.Classify(status, nil)
	printState(stdout, state, why)
	if state == cloud.StateWaiting {
		fmt.Fprintln(stdout, `Next: run "smartvpn-engine cloud-status -wait 30m" to wait for the decision.`)
	}
	return exitOK
}

// adoptEnrollmentKeySet checks the key set that came with the enrollment
// answer (D-SVPN-019 point 4) and stores it as this device's first key set.
// The enrollment is already recorded, here and at Cloud, whatever the
// outcome: a key set that fails means this engine would refuse every
// configuration from this Cloud, so the command says so and exits refused,
// rather than letting the device wait for an approval that cannot help.
func adoptEnrollmentKeySet(store secret.FileStore, e cloud.Enrollment, wg wgtypes.Key, raw string, stdout, stderr io.Writer) int {
	if raw == "" {
		fmt.Fprintln(stdout, "  key set:              none in Cloud's answer; it will be checked with the first configuration")
		return exitOK
	}
	refuse := func(err error) int {
		fmt.Fprintf(stderr, "%v\nThe key set that Smart Axus Cloud sent with the enrollment does not pass this engine's checks, so this engine would refuse every configuration from this Cloud. The enrollment itself is recorded, here and at Cloud. Check the -cloud address, and that this engine was built with Smart Axus's root key.\n", err)
		return exitRefused
	}
	roots, err := rootKeys()
	if err != nil {
		return refuse(err)
	}
	held, notes, err := cloud.LoadHeld(store, secret.ErrNotFound, cloud.Verifier{Roots: roots, Enrollment: e, WireGuard: wg}, clock())
	if err != nil {
		return fail(stderr, err)
	}
	for _, n := range notes {
		fmt.Fprintln(stderr, "note:", n)
	}
	ks, err := cloud.AdoptKeySet(raw, roots, held.KeySet)
	if err != nil {
		return refuse(err)
	}
	if err := cloud.SaveKeySet(store, ks); err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "  key set:              version %d, verified against the root key built into this engine (%s), and stored\n", ks.Version, ks.RootID)
	return exitOK
}

func printState(w io.Writer, s cloud.State, why string) {
	fmt.Fprintf(w, "state: %s\n  %s\n", s, why)
}

// resume loads this machine's identity and enrollment record.
func resume(keys string) (*cloud.Client, cloud.Enrollment, secret.IdentityKey, error) {
	store := secret.FileStore{Dir: keys}
	id, err := store.LoadIdentity()
	if errors.Is(err, secret.ErrIdentityNotFound) {
		return nil, cloud.Enrollment{}, id, cloud.ErrNotEnrolled
	}
	if err != nil {
		return nil, cloud.Enrollment{}, id, err
	}
	e, err := cloud.LoadEnrollment(store, secret.ErrNotFound, id.PublicKey())
	if err != nil {
		id.Wipe()
		return nil, cloud.Enrollment{}, id, err
	}
	c, err := cloud.Resume(e, id)
	if err != nil {
		id.Wipe()
		return nil, cloud.Enrollment{}, id, err
	}
	return c, e, id, nil
}

type stateReport struct {
	State      cloud.State `json:"state"`
	Detail     string      `json:"detail"`
	DeviceID   string      `json:"deviceId"`
	TenantID   string      `json:"tenantId"`
	DeviceName string      `json:"deviceName"`
	CloudURL   string      `json:"cloudUrl"`
	CheckedAt  time.Time   `json:"checkedAt"`
}

func cmdCloudStatus(args []string, stdout, stderr io.Writer) int {
	f := newFlags("cloud-status", stderr)
	keys := f.String("keys", secret.DefaultDir, "key store folder")
	wait := f.Duration("wait", 0, "keep asking until an administrator decides, for at most this long (for example 30m)")
	asJSON := f.Bool("json", false, "print JSON")
	if err := f.Parse(args); err != nil {
		return exitUsage
	}
	if *wait < 0 || f.NArg() > 0 {
		f.Usage()
		return exitUsage
	}
	client, e, id, err := resume(*keys)
	if err != nil {
		return fail(stderr, err)
	}
	defer id.Wipe()
	ctx, stop := signalContext()
	defer stop()

	var state cloud.State
	var why string
	if *wait == 0 {
		st, err := client.Status(ctx)
		if err == nil {
			err = cloud.CheckSameDevice(st, e)
		}
		state, why = cloud.Classify(st, err)
	} else {
		ctx, cancel := context.WithTimeout(ctx, *wait)
		defer cancel()
		opt := cloud.WaitOptions{Interval: pollInterval}
		if !*asJSON {
			fmt.Fprintf(stdout, "asking %s every %s, for at most %s (Ctrl-C stops)\n", e.CloudURL, pollInterval, *wait)
			opt.OnChange = func(s cloud.State, why string, at time.Time) {
				fmt.Fprintf(stdout, "%s  ", at.Local().Format("15:04:05"))
				printState(stdout, s, why)
			}
		}
		state, why = client.WaitForDecision(ctx, e, opt)
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(stateReport{State: state, Detail: why, DeviceID: e.DeviceID, TenantID: e.TenantID,
			DeviceName: e.DeviceName, CloudURL: e.CloudURL, CheckedAt: time.Now().UTC().Truncate(time.Second)})
	} else if *wait == 0 {
		fmt.Fprintf(stdout, "device %s (ID %s) with %s\n", e.DeviceName, e.DeviceID, e.CloudURL)
		printState(stdout, state, why)
	}
	return exitFor(state)
}

func cmdCloudConfig(args []string, stdout, stderr io.Writer) int {
	f := newFlags("cloud-config", stderr)
	keys := f.String("keys", secret.DefaultDir, "key store folder")
	asJSON := f.Bool("json", false, "print JSON")
	if err := f.Parse(args); err != nil {
		return exitUsage
	}
	if f.NArg() > 0 {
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

	held, err := s.loadHeld(stderr)
	if err != nil {
		return fail(stderr, err)
	}
	ans, err := s.client.Config(ctx)
	if err != nil {
		state, why := cloud.Classify(cloud.DeviceStatus{}, err)
		printState(stderr, state, why)
		return exitFor(state)
	}
	v, err := s.verifier(held).Verify(ans, clock())
	if err != nil {
		fmt.Fprintln(stderr, "refused:", err)
		return exitRefused
	}
	// Keeping the newest verified key set and configuration is what makes an
	// older one refused later.
	if err := cloud.SaveVerified(s.store, v); err != nil {
		return fail(stderr, err)
	}

	const notApplied = "Shown only: connect builds the tunnel from it."
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(struct {
			cloud.Config
			SignedBy      string `json:"signedBy"`
			KeySetVersion int64  `json:"keySetVersion"`
			Applied       bool   `json:"applied"`
			Note          string `json:"note"`
		}{v.Config, v.SignedBy, v.KeySet.Version, false, notApplied})
		return exitOK
	}
	cfg := v.Config
	fmt.Fprintf(stdout, "configuration for %s (ID %s), version %d\n", cfg.Name, cfg.DeviceID, cfg.Version)
	fmt.Fprintf(stdout, "  signed by Cloud key %s (key set version %d); signature and content checked\n", v.SignedBy, v.KeySet.Version)
	fmt.Fprintf(stdout, "  issued %s, valid until %s\n", cfg.IssuedAt.UTC().Format(time.RFC3339), cfg.ExpiresAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "  roles: %s\n  tunnel address: %s\n", strings.Join(cfg.Roles, ", "), cfg.Address)
	if len(cfg.Peers) == 0 {
		fmt.Fprintln(stdout, "  peers: none yet; an administrator has to create a connection to another approved device")
	} else {
		fmt.Fprintf(stdout, "  peers (%d):\n", len(cfg.Peers))
		for _, p := range cfg.Peers {
			reach := "no endpoint (it connects out)"
			if p.Endpoint != nil {
				reach = "endpoint " + *p.Endpoint
			}
			fmt.Fprintf(stdout, "    - %s (ID %s), address %s, %s\n      WireGuard public key %s\n", p.Name, p.DeviceID, strings.Join(p.AllowedIPs, ", "), reach, p.WireguardPublicKey)
		}
	}
	if un := cloud.Unreachable(v, s.local); len(un) > 0 {
		fmt.Fprintf(stdout, "  %d peer(s) cannot be reached: neither they nor this device has an endpoint\n", len(un))
	}
	fmt.Fprintln(stdout, notApplied)
	return exitOK
}

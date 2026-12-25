// Command smartvpn-engine is the Smart VPN Go Engine (Phase 1, Slices 2 and 4).
//
// It enrolls the machine with Smart Axus Cloud, waits for an administrator's
// approval, and builds the WireGuard tunnel from the configuration Cloud
// signs, after checking that signature against the root key built into the
// engine (D-SVPN-019). It verifies the result and reports honest connection
// status. A tunnel can also be built from a local configuration file, as in
// Slice 2. The private keys are generated and kept on this machine; the tool
// never prints or sends them.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"smartvpn/engine/internal/client/cloud"
	"smartvpn/engine/internal/core/config"
	"smartvpn/engine/internal/core/engine"
	"smartvpn/engine/internal/core/secret"
	"smartvpn/engine/internal/core/status"
	"smartvpn/engine/internal/core/trust"
)

// Exit codes.
const (
	exitOK           = 0
	exitError        = 1
	exitUsage        = 2
	exitRefused      = 3 // configuration or system state refused; nothing changed
	exitVerify       = 4 // changes made but the system did not match afterwards
	exitNotConnected = 5 // status: at least one peer is not connected
	exitPending      = 6 // cloud-status, cloud-config: waiting for an administrator's approval
)

const usage = `Usage: smartvpn-engine <command> [options]

Commands:
  keygen    create this machine's key pair and print the public key
  pubkey    print this machine's public key
  validate  check a configuration file without changing anything
  apply     make the WireGuard interface match a configuration file
  status    show whether each peer is really connected
  down      remove the engine's interface

  enroll          enroll this machine with Smart Axus Cloud (the code is read from standard input)
  cloud-status    ask Smart Axus Cloud whether this machine is approved
  cloud-config    fetch and check this machine's signed configuration, and show it (nothing is applied)
  cloud-endpoint  show, set or clear where other devices can reach this one
  connect         fetch and check the signed configuration, then build the tunnel from it
  disconnect      remove the tunnel built by connect (the configuration stays stored)
  run             keep the tunnel matched to Smart Axus Cloud's configuration until stopped

  status without -config shows the tunnel built by connect.

Run "smartvpn-engine <command> -h" for a command's options.
`

func main() {
	os.Exit(runIO(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runIO(args, strings.NewReader(""), stdout, stderr)
}

func runIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "keygen":
		return cmdKeygen(rest, stdout, stderr)
	case "pubkey":
		return cmdPubkey(rest, stdout, stderr)
	case "validate":
		return cmdValidate(rest, stdout, stderr)
	case "apply":
		return cmdApply(rest, stdout, stderr)
	case "status":
		return cmdStatus(rest, stdout, stderr)
	case "down":
		return cmdDown(rest, stdout, stderr)
	case "enroll":
		return cmdEnroll(rest, stdin, stdout, stderr)
	case "cloud-status":
		return cmdCloudStatus(rest, stdout, stderr)
	case "cloud-config":
		return cmdCloudConfig(rest, stdout, stderr)
	case "cloud-endpoint":
		return cmdCloudEndpoint(rest, stdout, stderr)
	case "connect":
		return cmdConnect(rest, stdout, stderr)
	case "disconnect":
		return cmdDisconnect(rest, stdout, stderr)
	case "run":
		return cmdRun(rest, stdout, stderr)
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usage)
		return exitUsage
	}
}

func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "error:", err)
	var ve *config.ValidationError
	var re *engine.RefusedError
	var vf *engine.VerifyError
	var ce *cloud.RefusedConfigError
	switch {
	case errors.As(err, &ve), errors.As(err, &re), errors.As(err, &ce), errors.Is(err, trust.ErrNoRoot):
		return exitRefused
	case errors.As(err, &vf):
		return exitVerify
	}
	return exitError
}

func cmdKeygen(args []string, stdout, stderr io.Writer) int {
	f := newFlags("keygen", stderr)
	keys := f.String("keys", secret.DefaultDir, "key store folder")
	if err := f.Parse(args); err != nil {
		return exitUsage
	}
	key, err := secret.FileStore{Dir: *keys}.Create()
	if err != nil {
		return fail(stderr, err)
	}
	defer key.Wipe()
	fmt.Fprintf(stdout, "created a new key pair; the private key stays in %s\npublic key: %s\n", *keys, key.PublicKey())
	return exitOK
}

func cmdPubkey(args []string, stdout, stderr io.Writer) int {
	f := newFlags("pubkey", stderr)
	keys := f.String("keys", secret.DefaultDir, "key store folder")
	if err := f.Parse(args); err != nil {
		return exitUsage
	}
	key, err := secret.FileStore{Dir: *keys}.Load()
	if err != nil {
		return fail(stderr, err)
	}
	defer key.Wipe()
	fmt.Fprintln(stdout, key.PublicKey())
	return exitOK
}

func loadConfig(path string) (config.File, error) {
	if path == "" {
		return config.File{}, errors.New("-config is required")
	}
	fh, err := os.Open(path)
	if err != nil {
		return config.File{}, err
	}
	defer fh.Close()
	return config.Parse(fh)
}

func cmdValidate(args []string, stdout, stderr io.Writer) int {
	f := newFlags("validate", stderr)
	cfgPath := f.String("config", "", "configuration file")
	keys := f.String("keys", secret.DefaultDir, "key store folder, to check that no peer is this machine")
	if err := f.Parse(args); err != nil {
		return exitUsage
	}
	file, err := loadConfig(*cfgPath)
	if err != nil {
		return fail(stderr, err)
	}
	var pub wgtypes.Key
	if key, err := (secret.FileStore{Dir: *keys}).Load(); err == nil {
		pub = key.PublicKey()
		key.Wipe()
	} else {
		fmt.Fprintf(stderr, "note: could not read this machine's key (%v); skipping the check that no peer is this machine\n", err)
	}
	d, err := config.Validate(file, pub)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "configuration is valid: interface %s, address %s, %d peer(s), roles %v\n",
		d.Interface.Name, d.Interface.Address, len(d.Peers), d.Roles)
	return exitOK
}

func cmdApply(args []string, stdout, stderr io.Writer) int {
	f := newFlags("apply", stderr)
	cfgPath := f.String("config", "", "configuration file")
	keys := f.String("keys", secret.DefaultDir, "key store folder")
	dry := f.Bool("dry-run", false, "show the changes without making them")
	if err := f.Parse(args); err != nil {
		return exitUsage
	}
	file, err := loadConfig(*cfgPath)
	if err != nil {
		return fail(stderr, err)
	}
	key, err := secret.FileStore{Dir: *keys}.Load()
	if err != nil {
		return fail(stderr, err)
	}
	defer key.Wipe()
	d, err := config.Validate(file, key.PublicKey())
	if err != nil {
		return fail(stderr, err)
	}
	dev, err := openDevice()
	if err != nil {
		return fail(stderr, err)
	}
	defer dev.Close()

	if *dry {
		plan, err := engine.Prepare(dev, d, key.PublicKey())
		if err != nil {
			return fail(stderr, err)
		}
		printPlan(stdout, plan, "would")
		return exitOK
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	plan, err := engine.Apply(dev, d, key, log)
	reportApply(stdout, plan, err)
	if err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

// reportApply says what apply did. A refusal changed nothing, so only the
// error (printed by the caller) is shown for it.
func reportApply(w io.Writer, plan engine.Plan, err error) {
	var re *engine.RefusedError
	var vf *engine.VerifyError
	switch {
	case err == nil:
		printPlan(w, plan, "applied")
		if !plan.Empty() {
			fmt.Fprintln(w, "verified: the system now matches the configuration")
		}
	case errors.As(err, &re), plan.Empty():
	case errors.As(err, &vf):
		printPlan(w, plan, "applied")
	default:
		printPlan(w, plan, "stopped by an error; some of these may have been made:\nplanned")
		fmt.Fprintln(w, "run apply again once the error is fixed; it changes only what still differs")
	}
}

func printPlan(w io.Writer, p engine.Plan, verb string) {
	lines := p.Lines()
	if len(lines) == 0 {
		fmt.Fprintln(w, "no changes: the system already matches the configuration")
		return
	}
	fmt.Fprintf(w, "%s %d change(s):\n", verb, len(lines))
	for _, l := range lines {
		fmt.Fprintln(w, "  -", l)
	}
}

func cmdStatus(args []string, stdout, stderr io.Writer) int {
	f := newFlags("status", stderr)
	cfgPath := f.String("config", "", "configuration file; without it, the tunnel built by connect is shown")
	keys := f.String("keys", secret.DefaultDir, "key store folder (without -config)")
	iface := interfaceFlag(f)
	asJSON := f.Bool("json", false, "print JSON")
	if err := f.Parse(args); err != nil {
		return exitUsage
	}
	if *cfgPath == "" {
		if !checkInterface(*iface, stderr) {
			return exitUsage
		}
		return cloudStatusReport(*keys, *iface, *asJSON, stdout, stderr)
	}
	file, err := loadConfig(*cfgPath)
	if err != nil {
		return fail(stderr, err)
	}
	d, err := config.Validate(file, wgtypes.Key{})
	if err != nil {
		return fail(stderr, err)
	}
	dev, err := openDevice()
	if err != nil {
		return fail(stderr, err)
	}
	defer dev.Close()
	rep, err := status.Collect(dev, d, time.Now())
	if err != nil {
		return fail(stderr, err)
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return fail(stderr, err)
		}
	} else {
		printStatus(stdout, rep, nil)
	}
	if !rep.Connected {
		return exitNotConnected
	}
	return exitOK
}

func cmdDown(args []string, stdout, stderr io.Writer) int {
	f := newFlags("down", stderr)
	cfgPath := f.String("config", "", "configuration file (its interface.name is removed)")
	if err := f.Parse(args); err != nil {
		return exitUsage
	}
	file, err := loadConfig(*cfgPath)
	if err != nil {
		return fail(stderr, err)
	}
	name := file.Interface.Name
	if !config.ValidInterfaceName(name) {
		return fail(stderr, &config.ValidationError{Problems: []string{fmt.Sprintf("interface.name %q is not valid", name)}})
	}
	dev, err := openDevice()
	if err != nil {
		return fail(stderr, err)
	}
	defer dev.Close()
	removed, err := engine.Down(dev, name)
	if err != nil {
		return fail(stderr, err)
	}
	if removed {
		fmt.Fprintf(stdout, "removed interface %s and its routes; the key stays in the key store\n", name)
	} else {
		fmt.Fprintf(stdout, "interface %s does not exist; nothing to do\n", name)
	}
	return exitOK
}

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"smartvpn/engine/internal/core/jws"
	"smartvpn/engine/internal/core/trust"
)

// keySetInput is what an operator writes for sign-keyset. The kid of each key
// is required as well as its public key: Cloud's create-signing-key prints
// both, so a public key copied wrongly to the offline computer no longer
// matches its ID and is refused.
type keySetInput struct {
	Version int64      `json:"version"`
	Keys    []keyInput `json:"keys"`
}

type keyInput struct {
	Kid       string    `json:"kid"`
	Purpose   string    `json:"purpose"`
	PublicKey string    `json:"publicKey"`
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
}

func cmdSignKeySet(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("sign-keyset", flag.ContinueOnError)
	f.SetOutput(stderr)
	keyPath := f.String("root", "", "the root key file (root.key)")
	inPath := f.String("in", "", "the key set to sign, as JSON (see show-keyset -as-input)")
	outPath := f.String("out", "", "where to write the signed key set; never replaced")
	prevPath := f.String("previous", "", "the key set in use now; the new one must have a higher version. Optional, but use it for every key set after the first")
	allow := f.Bool("allow-online", false, "allow a computer with a network connection (development and tests only)")
	if err := f.Parse(args); err != nil {
		return exitUsage
	}
	if *keyPath == "" || *inPath == "" || *outPath == "" || f.NArg() > 0 {
		fmt.Fprintln(stderr, "Usage: smartvpn-root sign-keyset -root root.key -in keyset.json -out keyset.jws [-previous keyset-now.jws]")
		f.PrintDefaults()
		return exitUsage
	}
	if !offlineOK(*allow, stderr) {
		return exitRefused
	}
	rootPub, code := rootPublicOf(*keyPath, stderr)
	if code != exitOK {
		return code
	}
	if _, err := os.Lstat(*outPath); err == nil {
		return refuse(stderr, fmt.Sprintf("%s already exists; a signed key set is never replaced. Choose another name", *outPath))
	} else if !errors.Is(err, fs.ErrNotExist) {
		return failed(stderr, err)
	}
	data, err := os.ReadFile(*inPath)
	if err != nil {
		return failed(stderr, err)
	}
	var in keySetInput
	if err := jws.DecodeStrict(data, &in); err != nil {
		return refuse(stderr, fmt.Sprintf("%s is not a key set in the expected form: %v", *inPath, err))
	}
	now := clock()
	keys, problems := checkInput(in, now)

	var prev *trust.KeySet
	if *prevPath != "" {
		text, err := readTrimmed(*prevPath)
		if err != nil {
			return failed(stderr, err)
		}
		ks, err := trust.VerifyKeySet(text, []ed25519.PublicKey{rootPub})
		if err != nil {
			return refuse(stderr, fmt.Sprintf("the previous key set %s does not verify with this root key: %v", *prevPath, err))
		}
		prev = &ks
		if in.Version <= ks.Version {
			problems = append(problems, fmt.Sprintf("version %d is not higher than the previous key set's version %d; devices keep the newest version they have and would refuse it", in.Version, ks.Version))
		}
	}
	if len(problems) > 0 {
		return refuse(stderr, problems...)
	}

	fmt.Fprintf(stdout, "To sign with root %s:\n", trust.KeyID(rootPub))
	describe(stdout, in.Version, keys, now)
	if prev != nil {
		describeChanges(stdout, *prev, keys)
	}

	pass, err := readPassphrase(stdin, stderr, "Passphrase of the root key (signs the key set above): ", false)
	if err != nil {
		return failed(stderr, err)
	}
	defer clear(pass)
	priv, err := openRoot(*keyPath, pass)
	if errors.Is(err, errWrongPassphrase) {
		return refuse(stderr, err.Error()+"; nothing was signed")
	} else if err != nil {
		return failed(stderr, err)
	}
	defer clear(priv)
	if !bytes.Equal(priv.Public().(ed25519.PublicKey), rootPub) {
		return refuse(stderr, "the private key inside root.key does not match the public key stored beside it; the file is damaged")
	}

	payload, err := trust.EncodeKeySet(in.Version, now, keys)
	if err != nil {
		return failed(stderr, err)
	}
	compact, err := jws.Sign(trust.TypeKeySet, trust.KeyID(rootPub), payload, func(b []byte) ([]byte, error) {
		return ed25519.Sign(priv, b), nil
	})
	if err != nil {
		return failed(stderr, err)
	}
	// Check the result with the engine's own code before it leaves this
	// computer: what is written is exactly what devices will accept.
	got, err := trust.VerifyKeySet(compact, []ed25519.PublicKey{rootPub})
	if err != nil {
		return failed(stderr, fmt.Errorf("the signed key set does not pass the engine's checks, so it was not written: %v", err))
	}
	if prev != nil {
		if err := trust.CheckNotOlder(*prev, got); err != nil {
			return failed(stderr, fmt.Errorf("the signed key set would not replace the previous one on devices, so it was not written: %v", err))
		}
	}
	if err := writeNew(*outPath, []byte(compact+"\n"), 0o644); err != nil {
		return failed(stderr, err)
	}
	fmt.Fprintf(stdout, "\nSigned key set version %d written to %s, issued %s.\n", got.Version, *outPath, utc(got.IssuedAt))
	fmt.Fprintln(stdout, "Carry this file (it holds no secret) to Smart Axus Cloud: SMARTVPN_SIGNING_KEY_SET_FILE, then restart the API.")
	return exitOK
}

// checkInput applies the key set rules before anything is signed. Every
// problem is listed, so the file can be fixed in one go.
func checkInput(in keySetInput, now time.Time) ([]trust.SigningKey, []string) {
	var problems []string
	add := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }
	if in.Version < 1 {
		add("version must be 1 or more")
	}
	if len(in.Keys) == 0 || len(in.Keys) > trust.MaxKeys {
		add("the key set lists %d keys; it must list 1 to %d", len(in.Keys), trust.MaxKeys)
	}
	var keys []trust.SigningKey
	seen := map[string]bool{}
	deviceConfig := false
	for i, k := range in.Keys {
		where := fmt.Sprintf("key %d", i+1)
		pub, err := trust.ParsePublicKey(k.PublicKey)
		switch {
		case err != nil:
			add("%s: publicKey is %v", where, err)
		case k.Kid != trust.KeyID(pub):
			add("%s: kid %q does not match its publicKey (whose ID is %s): the public key or the key ID was copied wrongly", where, k.Kid, trust.KeyID(pub))
		case seen[k.Kid]:
			add("%s: key %s is listed twice", where, k.Kid)
		}
		seen[k.Kid] = true
		if !trust.ValidPurpose(k.Purpose) {
			add("%s: purpose %q is not valid (for example \"device-config\")", where, k.Purpose)
		}
		if k.Purpose == trust.PurposeDeviceConfig {
			deviceConfig = true
		}
		switch {
		case k.NotBefore.IsZero() || k.NotAfter.IsZero():
			add("%s: notBefore and notAfter are required, as times such as 2027-01-01T00:00:00Z", where)
		case !k.NotBefore.Equal(k.NotBefore.Truncate(time.Second)) || !k.NotAfter.Equal(k.NotAfter.Truncate(time.Second)):
			add("%s: give notBefore and notAfter to the second, without fractions", where)
		case !k.NotAfter.After(k.NotBefore):
			add("%s: notAfter must be after notBefore", where)
		case k.NotAfter.Sub(k.NotBefore) > trust.MaxKeySpan:
			add("%s: it would be valid for %s; an online key lives at most %d days", where, k.NotAfter.Sub(k.NotBefore).Round(time.Hour), int(trust.MaxKeySpan.Hours()/24))
		case !k.NotAfter.After(now):
			add("%s: it ended at %s; leave expired keys out", where, utc(k.NotAfter))
		}
		keys = append(keys, trust.SigningKey{ID: k.Kid, Purpose: k.Purpose, PublicKey: pub, NotBefore: k.NotBefore, NotAfter: k.NotAfter})
	}
	if len(in.Keys) > 0 && !deviceConfig {
		add("no key is for %q: Smart Axus Cloud could not sign device configurations, and refuses to start with this key set", trust.PurposeDeviceConfig)
	}
	return keys, problems
}

func cmdShowKeySet(args []string, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("show-keyset", flag.ContinueOnError)
	f.SetOutput(stderr)
	pubPath := f.String("pub", "", "the root public key file (root.pub)")
	asInput := f.Bool("as-input", false, "print the key set as JSON for sign-keyset -in, to start the next version from it")
	if err := f.Parse(args); err != nil {
		return exitUsage
	}
	if *pubPath == "" || f.NArg() != 1 {
		fmt.Fprintln(stderr, "Usage: smartvpn-root show-keyset -pub root.pub [-as-input] keyset.jws")
		f.PrintDefaults()
		return exitUsage
	}
	text, err := readTrimmed(*pubPath)
	if err != nil {
		return failed(stderr, err)
	}
	root, err := trust.ParsePublicKey(text)
	if err != nil {
		return refuse(stderr, fmt.Sprintf("%s: %v", *pubPath, err))
	}
	compact, err := readTrimmed(f.Arg(0))
	if err != nil {
		return failed(stderr, err)
	}
	ks, err := trust.VerifyKeySet(compact, []ed25519.PublicKey{root})
	if err != nil {
		return refuse(stderr, fmt.Sprintf("%s does not verify with root %s: %v", f.Arg(0), trust.KeyID(root), err))
	}
	if *asInput {
		in := keySetInput{Version: ks.Version}
		for _, k := range ks.Keys {
			in.Keys = append(in.Keys, keyInput{Kid: k.ID, Purpose: k.Purpose, PublicKey: encodeKey(k.PublicKey), NotBefore: k.NotBefore.UTC(), NotAfter: k.NotAfter.UTC()})
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(in); err != nil {
			return failed(stderr, err)
		}
		return exitOK
	}
	fmt.Fprintf(stdout, "Key set signed by root %s, issued %s; signature and content checked.\n", ks.RootID, utc(ks.IssuedAt))
	describe(stdout, ks.Version, ks.Keys, clock())
	return exitOK
}

func describe(w io.Writer, version int64, keys []trust.SigningKey, now time.Time) {
	fmt.Fprintf(w, "  version %d, %d key(s):\n", version, len(keys))
	for _, k := range keys {
		fmt.Fprintf(w, "    - %s  %s\n      %s to %s (%s)\n", k.ID, k.Purpose, utc(k.NotBefore), utc(k.NotAfter), when(k, now))
	}
}

func when(k trust.SigningKey, now time.Time) string {
	days := func(d time.Duration) int { return int(d.Hours() / 24) }
	switch {
	case !k.NotAfter.After(now):
		return "EXPIRED"
	case now.Before(k.NotBefore):
		return fmt.Sprintf("starts in %d days", days(k.NotBefore.Sub(now)))
	default:
		return fmt.Sprintf("valid now, %d days left", days(k.NotAfter.Sub(now)))
	}
}

func describeChanges(w io.Writer, prev trust.KeySet, keys []trust.SigningKey) {
	was := map[string]bool{}
	for _, k := range prev.Keys {
		was[k.ID] = true
	}
	now := map[string]bool{}
	for _, k := range keys {
		now[k.ID] = true
	}
	fmt.Fprintf(w, "  compared with version %d:\n", prev.Version)
	changed := false
	for _, k := range keys {
		if !was[k.ID] {
			fmt.Fprintf(w, "    + added   %s (%s)\n", k.ID, k.Purpose)
			changed = true
		}
	}
	for _, k := range prev.Keys {
		if !now[k.ID] {
			fmt.Fprintf(w, "    - removed %s (%s): devices stop trusting it once they have this key set\n", k.ID, k.Purpose)
			changed = true
		}
	}
	if !changed {
		fmt.Fprintln(w, "    the same keys")
	}
}

func encodeKey(pub ed25519.PublicKey) string { return base64.RawURLEncoding.EncodeToString(pub) }

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"smartvpn/engine/internal/core/trust"
)

const (
	rootKeyFile = "root.key"
	rootPubFile = "root.pub"
)

var errWrongPassphrase = errors.New("the passphrase does not open this root key")

func cmdNewRoot(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("new-root", flag.ContinueOnError)
	f.SetOutput(stderr)
	out := f.String("out", "", "folder for root.key and root.pub; created if missing. Existing files are never replaced")
	allow := f.Bool("allow-online", false, "allow a computer with a network connection (development and tests only)")
	if err := f.Parse(args); err != nil {
		return exitUsage
	}
	if *out == "" || f.NArg() > 0 {
		fmt.Fprintln(stderr, "Usage: smartvpn-root new-root -out DIR")
		f.PrintDefaults()
		return exitUsage
	}
	if !offlineOK(*allow, stderr) {
		return exitRefused
	}
	keyPath, pubPath := filepath.Join(*out, rootKeyFile), filepath.Join(*out, rootPubFile)
	for _, p := range []string{keyPath, pubPath} {
		if _, err := os.Lstat(p); err == nil {
			return refuse(stderr, fmt.Sprintf("%s already exists; a root key is never replaced. Choose another folder", p))
		} else if !errors.Is(err, fs.ErrNotExist) {
			return failed(stderr, err)
		}
	}

	pass, err := readPassphrase(stdin, stderr, "Passphrase for the new root key: ", true)
	if errors.Is(err, errPassphrasesDiffer) {
		return refuse(stderr, "the two passphrases differ; nothing was written")
	} else if err != nil {
		return failed(stderr, err)
	}
	defer clear(pass)
	if n := utf8.RuneCount(pass); n < minPassphrase {
		return refuse(stderr, fmt.Sprintf("the passphrase has %d characters; use at least %d, for example five or more random words. Nothing was written", n, minPassphrase))
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return failed(stderr, err)
	}
	defer clear(priv)
	kid := trust.KeyID(pub)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "Smart Axus root "+kid, pass)
	if err != nil {
		return failed(stderr, err)
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return failed(stderr, err)
	}
	if err := writeNew(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		return failed(stderr, err)
	}
	// Open what was written, so a bad write shows now and not at the next
	// ceremony, when nothing could be done about it.
	back, err := openRoot(keyPath, pass)
	if err != nil || !bytes.Equal(back.Public().(ed25519.PublicKey), pub) {
		clear(back)
		os.Remove(keyPath)
		return failed(stderr, fmt.Errorf("the key written to %s did not open again (%v); it was removed and nothing is kept", keyPath, err))
	}
	clear(back)
	pubText := base64.RawURLEncoding.EncodeToString(pub)
	if err := writeNew(pubPath, []byte(pubText+"\n"), 0o644); err != nil {
		return failed(stderr, err)
	}

	fmt.Fprintf(stdout, `Root key made. Key ID: %s
  %s  the private key, encrypted with your passphrase. It never goes on a computer with a network connection.
  %s  the public key: %s

Next (D-SVPN-019):
  1. Copy the folder to two removable drives, and keep them in separate locked places.
  2. Check each copy:  smartvpn-root check-root -root <copy>/root.key -pub <copy>/root.pub
  3. Release engines trust this root once its public key is added to
     vpn client/internal/core/trust/roots_release.go:
         %q, // root %s, made %s
  4. Smart Axus Cloud gets the public key only:  SMARTVPN_SIGNING_ROOT_PUBLIC_KEY=%s
  5. Sign the first key set with sign-keyset.
`, kid, keyPath, pubPath, pubText, pubText, kid, clock().UTC().Format("2006-01-02"), pubText)
	return exitOK
}

func cmdCheckRoot(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("check-root", flag.ContinueOnError)
	f.SetOutput(stderr)
	keyPath := f.String("root", "", "the root key file (root.key)")
	pubPath := f.String("pub", "", "the root public key file (root.pub) it must match; optional")
	allow := f.Bool("allow-online", false, "allow a computer with a network connection (development and tests only)")
	if err := f.Parse(args); err != nil {
		return exitUsage
	}
	if *keyPath == "" || f.NArg() > 0 {
		fmt.Fprintln(stderr, "Usage: smartvpn-root check-root -root FILE [-pub FILE]")
		f.PrintDefaults()
		return exitUsage
	}
	if !offlineOK(*allow, stderr) {
		return exitRefused
	}
	pub, code := rootPublicOf(*keyPath, stderr)
	if code != exitOK {
		return code
	}
	if *pubPath != "" {
		if code := matchesPub(pub, *pubPath, stderr); code != exitOK {
			return code
		}
	}
	pass, err := readPassphrase(stdin, stderr, "Passphrase of the root key: ", false)
	if err != nil {
		return failed(stderr, err)
	}
	defer clear(pass)
	priv, err := openRoot(*keyPath, pass)
	if errors.Is(err, errWrongPassphrase) {
		return refuse(stderr, err.Error())
	} else if err != nil {
		return failed(stderr, err)
	}
	defer clear(priv)
	if !bytes.Equal(priv.Public().(ed25519.PublicKey), pub) {
		return refuse(stderr, "the private key inside root.key does not match the public key stored beside it; the file is damaged")
	}
	fmt.Fprintf(stdout, "root key %s opens with this passphrase\n  public key: %s\n", trust.KeyID(pub), base64.RawURLEncoding.EncodeToString(pub))
	if *pubPath != "" {
		fmt.Fprintf(stdout, "  matches %s\n", *pubPath)
	}
	return exitOK
}

// rootPublicOf reads the root's public key from root.key without the
// passphrase: OpenSSH's format keeps the public key unencrypted. A root key
// file that is not encrypted is refused.
func rootPublicOf(path string, stderr io.Writer) (ed25519.PublicKey, int) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, failed(stderr, err)
	}
	k, err := ssh.ParseRawPrivateKey(data)
	if err == nil {
		if p, ok := k.(*ed25519.PrivateKey); ok {
			clear(*p)
		}
		return nil, refuse(stderr, fmt.Sprintf("%s is not encrypted; a root key must be protected by a passphrase (ssh-keygen -p can add one)", path))
	}
	var missing *ssh.PassphraseMissingError
	if !errors.As(err, &missing) || missing.PublicKey == nil {
		return nil, refuse(stderr, fmt.Sprintf("%s is not a root key made by this tool: %v", path, err))
	}
	cpk, ok := missing.PublicKey.(ssh.CryptoPublicKey)
	if !ok {
		return nil, refuse(stderr, fmt.Sprintf("%s is not an Ed25519 key", path))
	}
	pub, ok := cpk.CryptoPublicKey().(ed25519.PublicKey)
	if !ok {
		return nil, refuse(stderr, fmt.Sprintf("%s is not an Ed25519 key", path))
	}
	return pub, exitOK
}

// openRoot decrypts root.key with the passphrase.
func openRoot(path string, pass []byte) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := ssh.ParseRawPrivateKeyWithPassphrase(data, pass)
	if errors.Is(err, x509.IncorrectPasswordError) {
		return nil, errWrongPassphrase
	} else if err != nil {
		return nil, err
	}
	p, ok := k.(*ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("not an Ed25519 key")
	}
	return *p, nil
}

func matchesPub(pub ed25519.PublicKey, pubPath string, stderr io.Writer) int {
	text, err := readTrimmed(pubPath)
	if err != nil {
		return failed(stderr, err)
	}
	want, err := trust.ParsePublicKey(text)
	if err != nil {
		return refuse(stderr, fmt.Sprintf("%s: %v", pubPath, err))
	}
	if !bytes.Equal(want, pub) {
		return refuse(stderr, fmt.Sprintf("%s holds root %s, but the root key file is root %s", pubPath, trust.KeyID(want), trust.KeyID(pub)))
	}
	return exitOK
}

// Command smartvpn-root is Smart Axus's offline root key tool (D-SVPN-019).
//
// It makes the root key and signs key sets. A key set is the versioned list of
// Smart Axus Cloud's online signing keys; every Go Engine checks it against
// the root public key built into the engine. The tool runs on a computer that
// is not connected to any network, about four times a year and in an
// emergency. It is never shipped to customers and is in no installer.
//
// The root's private key is kept in OpenSSH's format, encrypted with a
// passphrase (bcrypt KDF and AES-256-CTR, as ssh-keygen does), so standard
// tools can check it or change its passphrase. It is never printed. Key sets
// are checked with the engine's own code before they are written.
package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const (
	exitOK      = 0
	exitError   = 1
	exitUsage   = 2
	exitRefused = 3
)

// Seams for tests.
var (
	clock          = time.Now
	networkUp      = onlineInterfaces
	readPassphrase = readPassphraseFrom
)

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "new-root":
		return cmdNewRoot(args[1:], stdin, stdout, stderr)
	case "check-root":
		return cmdCheckRoot(args[1:], stdin, stdout, stderr)
	case "sign-keyset":
		return cmdSignKeySet(args[1:], stdin, stdout, stderr)
	case "show-keyset":
		return cmdShowKeySet(args[1:], stdout, stderr)
	case "help", "-h", "-help", "--help":
		usage(stdout)
		return exitOK
	}
	fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
	usage(stderr)
	return exitUsage
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Usage: smartvpn-root <command> [options]

Smart Axus's offline root key tool (D-SVPN-019). Run it only on a computer that
is not connected to any network.

Commands:
  new-root     make the root key: root.key (encrypted with a passphrase) and root.pub
  check-root   check that a copy of root.key opens with the passphrase and matches root.pub
  sign-keyset  sign a key set: the list of Smart Axus Cloud's online signing keys
  show-keyset  check a signed key set against root.pub and show it

The passphrase is typed when asked, never given on the command line. Nothing is
ever replaced: each command writes only files that do not exist yet.

Run "smartvpn-root <command> -h" for a command's options.
Exit codes: 0 done, 1 failed, 2 wrong usage, 3 refused (the reason is printed).
`)
}

// refuse prints why a command will not go ahead and returns exitRefused.
func refuse(stderr io.Writer, problems ...string) int {
	if len(problems) == 1 {
		fmt.Fprintf(stderr, "refused: %s\n", problems[0])
	} else {
		fmt.Fprintf(stderr, "refused:\n  - %s\n", strings.Join(problems, "\n  - "))
	}
	return exitRefused
}

func failed(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "error:", err)
	return exitError
}

// offlineOK enforces D-SVPN-019: the root key is made and used only on a
// computer with no network connection. allow is for development and tests.
func offlineOK(allow bool, stderr io.Writer) bool {
	up, err := networkUp()
	if err != nil {
		fmt.Fprintln(stderr, "error: cannot list this computer's network interfaces:", err)
		return false
	}
	if len(up) == 0 {
		return true
	}
	if allow {
		fmt.Fprintf(stderr, "warning: this computer has a network connection (%s); -allow-online is for development and tests only\n", strings.Join(up, ", "))
		return true
	}
	refuse(stderr, fmt.Sprintf("this computer has a network connection (%s). D-SVPN-019: the root key is made and used only on a computer that is not connected to any network. Disconnect it first (-allow-online is for development and tests only)", strings.Join(up, ", ")))
	return false
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

func utc(t time.Time) string { return t.UTC().Format(time.RFC3339) }

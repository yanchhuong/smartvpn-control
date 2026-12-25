package main

import (
	"bufio"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"golang.org/x/term"
)

// minPassphrase is the shortest passphrase new-root accepts, in characters.
// The root key file is the only protection a lost drive has, so the
// passphrase must be long: five or more random words.
const minPassphrase = 20

var errPassphrasesDiffer = errors.New("the two passphrases differ")

// readPassphraseFrom asks for a passphrase. From a terminal it is typed
// without echo, twice when confirm is set. From a pipe (scripts and tests)
// it is one line. It is never taken from the command line or the environment.
func readPassphraseFrom(stdin io.Reader, stderr io.Writer, prompt string, confirm bool) ([]byte, error) {
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fd := int(f.Fd())
		fmt.Fprint(stderr, prompt)
		p, err := term.ReadPassword(fd)
		fmt.Fprintln(stderr)
		if err != nil {
			return nil, err
		}
		if confirm {
			fmt.Fprint(stderr, "The same passphrase again: ")
			q, err := term.ReadPassword(fd)
			fmt.Fprintln(stderr)
			if err != nil {
				clear(p)
				return nil, err
			}
			same := subtle.ConstantTimeCompare(p, q) == 1
			clear(q)
			if !same {
				clear(p)
				return nil, errPassphrasesDiffer
			}
		}
		return p, nil
	}
	line, err := bufio.NewReader(stdin).ReadBytes('\n')
	if err != nil && !(errors.Is(err, io.EOF) && len(line) > 0) {
		return nil, errors.New("no passphrase on standard input")
	}
	n := len(line)
	for n > 0 && (line[n-1] == '\n' || line[n-1] == '\r') {
		n--
	}
	p := make([]byte, n)
	copy(p, line)
	clear(line)
	return p, nil
}

// onlineInterfaces lists the network interfaces that are up and have an
// address other devices could reach: anything but loopback and link-local.
func onlineInterfaces() ([]string, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var up []string
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.IsLoopback() || n.IP.IsLinkLocalUnicast() || n.IP.IsUnspecified() {
				continue
			}
			up = append(up, fmt.Sprintf("%s %s", i.Name, n.IP))
			break
		}
	}
	return up, nil
}

func readTrimmed(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// Package roles decides which Go Engine role modules may run (D-SVPN-011).
//
// One engine contains the Client, Connector and Relay roles. A role runs only
// when configuration explicitly assigns it, and Connector and Relay also need
// signed, authorized configuration from Smart Axus Cloud or the Local Server
// (threat T-28). That does not exist yet, so for now they are always refused.
package roles

import (
	"fmt"
	"sort"
)

// Role is one capability of the Go Engine.
type Role string

const (
	Client    Role = "client"
	Connector Role = "connector"
	Relay     Role = "relay"
)

// Default is what runs when configuration names no roles.
var Default = []Role{Client}

type info struct {
	available bool
	why       string // why it cannot run yet
}

var registry = map[Role]info{
	Client:    {available: true},
	Connector: {why: "the Connector role routes traffic into a LAN and may only be switched on by signed, authorized configuration from Smart Axus Cloud or the Local Server; that arrives in a later slice (Phase 3)"},
	Relay:     {why: "the Relay role only runs on authorized relay infrastructure, switched on by signed configuration; that arrives in a later phase (Phase 4)"},
}

// Resolve checks the requested roles and returns the ones that will run.
// It returns every problem found, so a configuration can be fixed in one go.
func Resolve(requested []string) ([]Role, []string) {
	if len(requested) == 0 {
		return append([]Role(nil), Default...), nil
	}
	var active []Role
	var problems []string
	seen := map[Role]bool{}
	for _, name := range requested {
		r := Role(name)
		inf, known := registry[r]
		switch {
		case !known:
			problems = append(problems, fmt.Sprintf("roles: unknown role %q (known roles: %s)", name, knownNames()))
		case seen[r]:
			problems = append(problems, fmt.Sprintf("roles: %q is listed twice", name))
		case !inf.available:
			problems = append(problems, fmt.Sprintf("roles: %q cannot be switched on: %s", name, inf.why))
		default:
			active = append(active, r)
		}
		seen[r] = true
	}
	if len(problems) == 0 && !contains(active, Client) {
		problems = append(problems, "roles: this engine build needs the client role")
	}
	return active, problems
}

func contains(rs []Role, r Role) bool {
	for _, x := range rs {
		if x == r {
			return true
		}
	}
	return false
}

func knownNames() string {
	names := make([]string, 0, len(registry))
	for r := range registry {
		names = append(names, string(r))
	}
	sort.Strings(names)
	return fmt.Sprint(names)
}

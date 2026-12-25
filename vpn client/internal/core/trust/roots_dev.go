//go:build !release

package trust

// Release reports whether this is a release build.
const Release = false

// devRootKey is the development root's public key: Base64url without padding
// of the raw 32-byte Ed25519 key. It exists only in development and test
// builds and is set when building, for example for the lab:
//
//	go build -ldflags "-X smartvpn/engine/internal/core/trust.devRootKey=$(tr -d '\n' < root.pub)" ./cmd/smartvpn-engine
//
// Release builds (-tags release) do not have this variable, so they can never
// be given the development root (D-SVPN-019).
var devRootKey string

func builtInRootKeys() []string {
	if devRootKey == "" {
		return nil
	}
	return []string{devRootKey}
}

//go:build release

package trust

// Release reports whether this is a release build.
const Release = true

// releaseRootKeys are Smart Axus's production root public keys (Base64url
// without padding of the raw 32-byte Ed25519 key). The list is empty until
// the root key ceremony of D-SVPN-019 has been held, so a release build
// refuses every configuration from Cloud until then. Only public keys belong
// here: the root's private key never enters this repository.
var releaseRootKeys = []string{}

func builtInRootKeys() []string { return releaseRootKeys }

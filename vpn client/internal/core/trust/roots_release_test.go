//go:build release

package trust

import (
	"errors"
	"testing"
)

// Until the root key ceremony, a release build has no root and refuses every
// configuration from Cloud. It has no build-time variable that could give it
// the development root.
func TestReleaseBuildHasNoRootYet(t *testing.T) {
	if !Release {
		t.Fatal("not a release build")
	}
	if _, err := Roots(); !errors.Is(err, ErrNoRoot) {
		t.Fatalf("Roots: %v", err)
	}
}

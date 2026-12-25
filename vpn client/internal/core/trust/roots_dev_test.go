//go:build !release

package trust

import (
	"errors"
	"testing"
	"time"

	"smartvpn/engine/internal/core/trust/trusttest"
)

func TestBuiltInRoot(t *testing.T) {
	saved := devRootKey
	t.Cleanup(func() { devRootKey = saved })

	devRootKey = ""
	if _, err := Roots(); !errors.Is(err, ErrNoRoot) {
		t.Fatalf("no root: %v", err)
	}
	a := trusttest.New(time.Now())
	devRootKey = a.RootText() + "\n"
	got, err := Roots()
	if err != nil || len(got) != 1 || !got[0].Equal(a.RootPublic()) {
		t.Fatalf("Roots = %v, %v", got, err)
	}
	for _, bad := range []string{"not-a-key", a.RootText() + "=", a.RootText()[:42]} {
		devRootKey = bad
		if _, err := Roots(); err == nil || errors.Is(err, ErrNoRoot) {
			t.Errorf("malformed root %q: %v", bad, err)
		}
	}
}

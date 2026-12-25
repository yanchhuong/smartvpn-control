package roles

import (
	"slices"
	"testing"
)

func TestOnlyClientRuns(t *testing.T) {
	if got, problems := Resolve(nil); len(problems) != 0 || !slices.Equal(got, []Role{Client}) {
		t.Fatalf("default = %v %v, want [client]", got, problems)
	}
	if got, problems := Resolve([]string{"client"}); len(problems) != 0 || !slices.Equal(got, []Role{Client}) {
		t.Fatalf("[client] = %v %v", got, problems)
	}
	for _, req := range [][]string{{"connector"}, {"relay"}, {"client", "connector"}, {"client", "relay"}} {
		if got, problems := Resolve(req); len(problems) == 0 {
			t.Errorf("%v was accepted as %v; Connector and Relay must stay off until authorized configuration exists", req, got)
		}
	}
}

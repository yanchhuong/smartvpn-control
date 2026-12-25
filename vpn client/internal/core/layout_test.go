// Package core_test guards the engine's layout. internal/core is shared by
// every role, so it must never depend on a role's own code: the Client role
// (internal/client) today, and the Connector and Relay roles later. Role code
// builds on core, never the other way round (D-SVPN-011).
package core_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var rolePackages = []string{
	"smartvpn/engine/internal/client",
	"smartvpn/engine/internal/connector",
	"smartvpn/engine/internal/relay",
}

func TestCoreDoesNotImportRoleCode(t *testing.T) {
	files := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		files++
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			for _, role := range rolePackages {
				if p == role || strings.HasPrefix(p, role+"/") {
					t.Errorf("internal/core/%s imports %s: shared code must not depend on a role's code", path, p)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 20 {
		t.Fatalf("only %d Go files found under internal/core; the walk is not looking where it should", files)
	}
}

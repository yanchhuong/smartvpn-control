package wgdevice

import (
	"reflect"
	"strings"
	"testing"
)

// State must never be able to carry a private or preshared key.
func TestStateHasNoSecretFields(t *testing.T) {
	for _, typ := range []reflect.Type{reflect.TypeFor[State](), reflect.TypeFor[Peer]()} {
		for i := range typ.NumField() {
			f := typ.Field(i)
			name := strings.ToLower(f.Name)
			if strings.Contains(name, "private") && f.Type.Kind() != reflect.Bool || strings.Contains(name, "preshared") {
				t.Errorf("%s.%s could hold a secret", typ.Name(), f.Name)
			}
		}
	}
}

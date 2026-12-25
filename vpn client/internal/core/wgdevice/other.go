//go:build !linux

package wgdevice

// Open returns ErrUnsupported: only Linux is implemented so far. The Windows
// Client device layer comes with Slice 4.
func Open() (Device, error) { return nil, ErrUnsupported }

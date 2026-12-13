//go:build !linux || !cgo
// +build !linux !cgo

// Package cli implements webctl control-plane commands and configuration helpers.
package cli

// setPostfixKeyACL is a no-op on non-Linux systems.
func setPostfixKeyACL(_ string) error {
	return nil
}

// setPostfixDirACL is a no-op on non-Linux systems.
func setPostfixDirACL(_ string) error {
	return nil
}

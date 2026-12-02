//go:build !darwin || !cgo

package main

import (
	"crypto/tls"
	"fmt"
)

func loadKeychainIdentity(string) (tls.Certificate, func(), error) {
	return tls.Certificate{}, nil, fmt.Errorf("macOS Keychain identity support requires a macOS build with cgo")
}

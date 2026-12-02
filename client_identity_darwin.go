//go:build darwin && cgo

package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/github/smimesign/certstore"
)

func loadKeychainIdentity(selector string) (tls.Certificate, func(), error) {
	store, err := certstore.Open()
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("open macOS Keychain: %w", err)
	}
	identities, err := store.Identities()
	if err != nil {
		store.Close()
		return tls.Certificate{}, nil, fmt.Errorf("list macOS Keychain identities: %w", err)
	}
	closeIdentities := func() {
		for _, identity := range identities {
			identity.Close()
		}
		store.Close()
	}
	var selected certstore.Identity
	var leaf *x509.Certificate
	for _, identity := range identities {
		cert, err := identity.Certificate()
		if err != nil {
			continue
		}
		fingerprint := fmt.Sprintf("%x", sha256.Sum256(cert.Raw))
		if cert.Subject.CommonName != selector && !strings.EqualFold(fingerprint, selector) {
			continue
		}
		if leaf != nil && !bytes.Equal(leaf.Raw, cert.Raw) {
			closeIdentities()
			return tls.Certificate{}, nil, fmt.Errorf("multiple Keychain certificates match, specify the SHA-256 fingerprint")
		}
		if leaf == nil {
			selected, leaf = identity, cert
		}
	}
	if selected == nil {
		closeIdentities()
		return tls.Certificate{}, nil, fmt.Errorf("no macOS Keychain identity matches PAPERLESS_CLIENT_IDENTITY")
	}
	if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		closeIdentities()
		return tls.Certificate{}, nil, fmt.Errorf("the macOS Keychain client identity must use ECDSA")
	}
	signer, err := selected.Signer()
	if err != nil {
		closeIdentities()
		return tls.Certificate{}, nil, fmt.Errorf("access the macOS Keychain signer: %w", err)
	}
	key := &keychainSigner{Signer: signer}
	// shortcut: send the self-signed leaf, include intermediates for a CA-issued client identity.
	return tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}, func() {
		// An OS permission dialog can outlive the HTTP request. Exit can release those references.
		if !key.mu.TryLock() {
			return
		}
		defer key.mu.Unlock()
		key.closed = true
		closeIdentities()
	}, nil
}

type keychainSigner struct {
	crypto.Signer
	mu     sync.Mutex
	closed bool
}

func (s *keychainSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	// Keychain caches the private key reference on its first signature.
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, fmt.Errorf("the macOS Keychain client identity is closed")
	}
	return s.Signer.Sign(rand, digest, opts)
}

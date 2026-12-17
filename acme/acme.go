//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

// Package acme implements automated Let's Encrypt certificate
// management.
package acme

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"github.com/caddyserver/certmagic"
)

// Manager implements ACME certificate manager.
type Manager struct {
	magic   *certmagic.Config
	issuer  *certmagic.ACMEIssuer
	domain  string
	address string
}

// New creates a new ACME certificate manager.
func New(domain, email, stateDir, address string, staging bool) (
	*Manager, error) {

	if domain == "" || email == "" {
		return nil, fmt.Errorf("ACME domain and email are required")
	}

	storage := filepath.Join(stateDir, "acme")
	if err := os.MkdirAll(storage, 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(storage, 0700); err != nil {
		return nil, err
	}

	// Configure persistent storage and the certificate key type.
	certmagic.Default.Storage = &certmagic.FileStorage{
		Path: storage,
	}
	certmagic.Default.KeySource = certmagic.StandardKeyGenerator{
		KeyType: certmagic.P256,
	}

	// Configure the ACME account.
	certmagic.DefaultACME.Email = email
	certmagic.DefaultACME.Agreed = true

	// Use HTTP-01. Our application does not listen on TLS port 443.
	certmagic.DefaultACME.DisableHTTPChallenge = false
	certmagic.DefaultACME.DisableTLSALPNChallenge = true

	if staging {
		certmagic.DefaultACME.CA =
			certmagic.LetsEncryptStagingCA
	} else {
		certmagic.DefaultACME.CA =
			certmagic.LetsEncryptProductionCA
	}

	magic := certmagic.NewDefault()

	issuer := certmagic.NewACMEIssuer(magic, certmagic.DefaultACME)
	magic.Issuers = []certmagic.Issuer{issuer}

	return &Manager{
		magic:   magic,
		issuer:  issuer,
		domain:  domain,
		address: address,
	}, nil
}

// TLSConfig returns TLS configuration using the ACME certificates.
func (m *Manager) TLSConfig() *tls.Config {
	return m.magic.TLSConfig()
}

// HTTPHandler implements ACME enrollment HTTP calls.
func (m *Manager) HTTPHandler(fallback http.Handler) http.Handler {
	return m.issuer.HTTPChallengeHandler(fallback)
}

// Manage handles ACME certificate acquisition and renewal.
func (m *Manager) Manage(ctx context.Context) error {
	return m.magic.ManageAsync(ctx, []string{m.domain})
}

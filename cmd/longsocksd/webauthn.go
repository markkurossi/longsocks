//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/markkurossi/longsocks/log"
	"github.com/markkurossi/longsocks/userauth"
)

const (
	enrollCookieName  = "__Host-longsocks-enroll"
	maxCredentialSize = 1 << 20 // 1 MiB
)

func newWebAuthn() (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{
		RPID:          config.Longsocksd.WebAuthn.RPID,
		RPDisplayName: config.Longsocksd.WebAuthn.Name,
		RPOrigins:     []string{config.WebAuthnOrigin()},

		AttestationPreference: protocol.PreferNoAttestation,

		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
	})
}

func registrationKey(token string) ([32]byte, error) {
	var zero [32]byte

	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 32 {
		return zero, errors.New("invalid registration token")
	}

	return sha256.Sum256(raw), nil
}

func (h *HTTPD) enrollPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set(
		"Content-Security-Policy",
		"default-src 'none'; "+
			"script-src 'self'; "+
			"style-src 'self'; "+
			"connect-src 'self'; "+
			"base-uri 'none'; "+
			"form-action 'self'; "+
			"frame-ancestors 'none'",
	)

	http.ServeFileFS(w, r, webFS, "static/enroll.html")
}

func (h *HTTPD) enrollStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Only accept requests from our own browser origin.
	if r.Header.Get("Origin") != h.origin {
		log.Errorf("invalid origin: %v, expected %v",
			r.Header.Get("Origin"), h.origin)
		http.Error(w, "invalid origin", http.StatusForbidden)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	defer r.Body.Close()

	var req struct {
		Token string `json:"token"`
	}

	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(&req); err != nil || req.Token == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	key, err := registrationKey(req.Token)
	if err != nil {
		http.Error(w, "invalid or expired registration",
			http.StatusGone)
		return
	}

	// Atomically claim the invitation.
	pendingM.Lock()

	reg, ok := pendingUsers[key]
	if !ok || reg.Claimed || time.Now().After(reg.ExpiresAt) {
		pendingM.Unlock()
		http.Error(w, "invalid or expired registration",
			http.StatusGone)
		return
	}

	reg.Claimed = true
	pendingM.Unlock()

	// Generate the WebAuthn challenge and creation options.
	creation, session, err := h.webAuthn.BeginRegistration(
		reg.User, webauthn.WithRegistrationOrigin(h.origin))
	if err != nil {
		pendingM.Lock()
		reg.Claimed = false
		pendingM.Unlock()

		http.Error(w, "failed to initialize registration",
			http.StatusInternalServerError)
		return
	}

	// Create a separate opaque browser session for the ceremony.
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		http.Error(w, "failed to create enrollment session",
			http.StatusInternalServerError)
		return
	}

	cookieValue := base64.RawURLEncoding.EncodeToString(raw[:])
	sessionKey := sha256.Sum256(raw[:])

	expires := time.Now().Add(5 * time.Minute)

	pendingM.Lock()

	// Consume the invitation and retain the WebAuthn ceremony state.
	delete(pendingUsers, key)

	pendingEnrollments[sessionKey] = &userauth.Enrollment{
		User:      reg.User,
		Session:   *session,
		ExpiresAt: expires,
	}

	pendingM.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     enrollCookieName,
		Value:    cookieValue,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   300,
	})

	// CredentialCreation has the "publicKey" wrapper expected by
	// the browser's WebAuthn registration API.
	if err := json.NewEncoder(w).Encode(creation); err != nil {
		// The invitation has already been consumed. The short-lived
		// enrollment session will expire if the response was lost.
		log.Errorf("encode WebAuthn registration options: %v", err)
	}
}

func (h *HTTPD) enrollFinish(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Reject cross-origin requests.
	if r.Header.Get("Origin") != h.origin {
		http.Error(w, "invalid origin", http.StatusForbidden)
		return
	}

	// Retrieve the opaque enrollment session cookie.
	cookie, err := r.Cookie(enrollCookieName)
	if err != nil {
		http.Error(w, "enrollment session missing", http.StatusUnauthorized)
		return
	}

	raw, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil || len(raw) != 32 {
		http.Error(w, "invalid enrollment session", http.StatusUnauthorized)
		return
	}

	key := sha256.Sum256(raw)

	// Atomically claim this enrollment session.
	pendingM.Lock()

	pending, ok := pendingEnrollments[key]
	if !ok || pending.Claimed || time.Now().After(pending.ExpiresAt) {
		delete(pendingEnrollments, key)
		pendingM.Unlock()

		http.Error(w, "enrollment session expired", http.StatusGone)
		return
	}

	pending.Claimed = true
	pendingM.Unlock()

	// The ceremony is one-time-use.
	// Clear the pending session and browser cookie on completion.
	// Set this before any response body or WriteHeader call.

	http.SetCookie(w, &http.Cookie{
		Name:     enrollCookieName,
		Value:    "",
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})

	defer func() {
		pendingM.Lock()
		delete(pendingEnrollments, key)
		pendingM.Unlock()
	}()

	r.Body = http.MaxBytesReader(w, r.Body, maxCredentialSize)
	defer r.Body.Close()

	// Verify the authenticator's response.
	credential, err := h.webAuthn.FinishRegistration(pending.User,
		pending.Session, r)
	if err != nil {
		log.Errorf("WebAuthn registration failed for %s: %v",
			pending.User.DisplayName, err)

		http.Error(w, "passkey registration verification failed",
			http.StatusBadRequest)
		return
	}

	if credential == nil || len(credential.ID) == 0 {
		http.Error(w, "invalid credential", http.StatusBadRequest)
		return
	}

	// Guard against accidental duplicate credentials.
	for _, existing := range pending.User.Credentials {
		if bytes.Equal(existing.ID, credential.ID) {
			http.Error(w, "credential already registered", http.StatusConflict)
			return
		}
	}

	// Add the newly verified credential.
	pending.User.Credentials = append(
		pending.User.Credentials,
		*credential,
	)

	pending.User.Status = "active"

	// Persist only after successful WebAuthn verification.
	err = pending.User.Save()
	if err != nil {
		log.Errorf("failed to save user %s: %v", pending.User.DisplayName, err)
		http.Error(w, "failed to save registration",
			http.StatusInternalServerError)
		return
	}

	// Do not expose the credential's public key or attestation data.
	_ = json.NewEncoder(w).Encode(struct {
		OK bool `json:"ok"`
	}{
		OK: true,
	})
}

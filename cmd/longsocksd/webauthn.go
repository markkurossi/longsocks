//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/markkurossi/go-libs/uuid"
	"github.com/markkurossi/longsocks/log"
	"github.com/markkurossi/longsocks/userauth"
)

const (
	enrollCookieName  = "__Host-longsocks-enroll"
	maxCredentialSize = 1 << 20 // 1 MiB

	loginCookieName   = "__Host-longsocks_login"
	sessionCookieName = "__Host-longsocks_session"

	loginTimeout   = 5 * time.Minute
	sessionTimeout = 12 * time.Hour
)

type loginCeremony struct {
	Session   webauthn.SessionData
	ExpiresAt time.Time
}

type browserSession struct {
	UserID       uuid.UUID
	CredentialID []byte
	CreatedAt    time.Time
	ExpiresAt    time.Time
}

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
		log.Errorf(
			"BeginRegistration failed: %v: "+
				"(RPID=%q, origin=%q, userHandleLen=%d)",
			err,
			config.Longsocksd.WebAuthn.RPID,
			h.origin,
			len(reg.User.WebAuthnID()),
		)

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

func newOpaqueToken() (string, [32]byte, error) {
	var raw, zero [32]byte

	if _, err := rand.Read(raw[:]); err != nil {
		return "", zero, err
	}

	return base64.RawURLEncoding.EncodeToString(raw[:]),
		sha256.Sum256(raw[:]), nil
}

func (h *HTTPD) loginPage(w http.ResponseWriter, r *http.Request) {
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

	http.ServeFileFS(w, r, webFS, "static/login.html")
}

func (h *HTTPD) loginStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if r.Header.Get("Origin") != h.origin {
		http.Error(w, "invalid origin", http.StatusForbidden)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")

	assertion, state, err := h.webAuthn.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationRequired),
		webauthn.WithLoginOrigin(h.origin),
	)
	if err != nil {
		log.Errorf("begin WebAuthn login: %v", err)
		http.Error(w, "could not start login",
			http.StatusInternalServerError)
		return
	}

	token, key, err := newOpaqueToken()
	if err != nil {
		http.Error(w, "could not create login session",
			http.StatusInternalServerError)
		return
	}

	expires := time.Now().Add(loginTimeout)

	// Preserve a shorter expiration if the WebAuthn library
	// has configured an enforced timeout.
	if !state.Expires.IsZero() && state.Expires.Before(expires) {
		expires = state.Expires
	}

	h.m.Lock()

	// Opportunistically remove expired ceremonies.
	now := time.Now()
	for k, v := range h.pendingLogins {
		if now.After(v.ExpiresAt) {
			delete(h.pendingLogins, k)
		}
	}

	h.pendingLogins[key] = loginCeremony{
		Session:   *state,
		ExpiresAt: expires,
	}

	h.m.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     loginCookieName,
		Value:    token,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Expires:  expires,
		MaxAge:   int(time.Until(expires).Seconds()),
	})

	// CredentialAssertion already has the required JSON
	// wrapper: {"publicKey": {...}}.
	if err := json.NewEncoder(w).Encode(assertion); err != nil {
		log.Errorf("encode WebAuthn login options: %v", err)
	}
}

func (h *HTTPD) loginFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if r.Header.Get("Origin") != h.origin {
		http.Error(w, "invalid origin", http.StatusForbidden)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")

	cookie, err := r.Cookie(loginCookieName)
	if err != nil {
		http.Error(w, "login session missing", http.StatusUnauthorized)
		return
	}

	raw, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil || len(raw) != 32 {
		http.Error(w, "invalid login session", http.StatusUnauthorized)
		return
	}

	key := sha256.Sum256(raw)

	// Clear the login cookie on every finish attempt.
	http.SetCookie(w, &http.Cookie{
		Name:     loginCookieName,
		Value:    "",
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})

	// Consume the challenge atomically.
	h.m.Lock()

	ceremony, ok := h.pendingLogins[key]
	delete(h.pendingLogins, key)

	h.m.Unlock()

	if !ok || time.Now().After(ceremony.ExpiresAt) {
		http.Error(w, "login session expired", http.StatusGone)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 128*1024)

	// Resolve the discoverable credential to a Longsocks user.
	lookupUser := func(rawID, userHandle []byte) (webauthn.User, error) {
		user, err := userauth.FindByCredentialID(rawID)
		if err != nil || user == nil {
			return nil, errors.New("unknown credential")
		}

		if user.Status != "active" {
			return nil, errors.New("account is not active")
		}

		if !bytes.Equal(user.Handle, userHandle) {
			return nil, errors.New("user handle mismatch")
		}

		return user, nil
	}

	// Verify challenge, origin, RP ID, user verification,
	// credential ownership and assertion signature.
	passkeyUser, credential, err := h.webAuthn.FinishPasskeyLogin(
		lookupUser, ceremony.Session, r)
	if err != nil {
		log.Debugf("WebAuthn login failed: %v", err)
		http.Error(w, "passkey authentication failed", http.StatusUnauthorized)
		return
	}

	user, ok := passkeyUser.(*userauth.User)
	if !ok || credential == nil {
		http.Error(w, "invalid authentication result",
			http.StatusInternalServerError)
		return
	}

	// FinishPasskeyLogin returns an updated credential with
	// the authenticator counter and flags. Replace the stored
	// credential before issuing the session.
	found := false

	for i := range user.Credentials {
		if bytes.Equal(user.Credentials[i].ID, credential.ID) {
			user.Credentials[i] = *credential
			found = true
			break
		}
	}
	if !found {
		http.Error(w, "credential not found", http.StatusUnauthorized)
		return
	}

	err = user.Save()
	if err != nil {
		log.Errorf("save authenticated user %s: %v", user.ID, err)
		http.Error(w, "could not update user", http.StatusInternalServerError)
		return
	}

	// Create a completely new authenticated session.
	err = h.createSession(w, user, credential.ID)
	if err != nil {
		log.Errorf("create browser session: %v", err)
		http.Error(w, "could not create session",
			http.StatusInternalServerError)
		return
	}

	_ = json.NewEncoder(w).Encode(struct {
		OK          bool   `json:"ok"`
		DisplayName string `json:"display_name"`
	}{
		OK:          true,
		DisplayName: user.DisplayName,
	})
}

func (h *HTTPD) createSession(w http.ResponseWriter, user *userauth.User,
	credentialID []byte) error {

	token, key, err := newOpaqueToken()
	if err != nil {
		return err
	}

	now := time.Now()
	expires := now.Add(sessionTimeout)

	session := browserSession{
		UserID:       user.ID,
		CredentialID: append([]byte(nil), credentialID...),
		CreatedAt:    now,
		ExpiresAt:    expires,
	}

	h.m.Lock()

	// Opportunistically clean expired sessions.
	for k, s := range h.sessions {
		if now.After(s.ExpiresAt) {
			delete(h.sessions, k)
		}
	}

	h.sessions[key] = session
	h.m.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Expires:  expires,
		MaxAge:   int(sessionTimeout.Seconds()),
	})

	return nil
}

type contextKey int

const userContextKey contextKey = iota

func UserFromContext(ctx context.Context) (*userauth.User, bool) {
	user, ok := ctx.Value(userContextKey).(*userauth.User)
	return user, ok
}

func sessionKey(token string) ([32]byte, error) {
	var zero [32]byte

	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 32 {
		return zero, errors.New("invalid session token")
	}

	return sha256.Sum256(raw), nil
}

func (h *HTTPD) authenticateRequest(r *http.Request) (
	*userauth.User, [32]byte, error) {

	var zero [32]byte

	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return nil, zero, err
	}

	key, err := sessionKey(cookie.Value)
	if err != nil {
		return nil, zero, err
	}

	h.m.Lock()
	session, ok := h.sessions[key]

	if ok && time.Now().After(session.ExpiresAt) {
		delete(h.sessions, key)
		ok = false
	}
	h.m.Unlock()

	if !ok {
		return nil, key, errors.New("session expired")
	}

	// Always load the current user record. This means disabling
	// an account takes effect without waiting for session expiry.
	user, err := userauth.FindByID(session.UserID)
	if err != nil || user == nil {
		h.deleteSession(key)
		return nil, key, errors.New("unknown user")
	}

	if user.Status != "active" {
		h.revokeUserSessions(user.ID)
		return nil, key, errors.New("user disabled")
	}

	// A session must remain tied to an existing credential.
	credentialExists := false

	for _, credential := range user.Credentials {
		if bytes.Equal(credential.ID, session.CredentialID) {
			credentialExists = true
			break
		}
	}

	if !credentialExists {
		h.deleteSession(key)
		return nil, key, errors.New("credential revoked")
	}

	return user, key, nil
}

func (h *HTTPD) deleteSession(key [32]byte) {
	h.m.Lock()
	delete(h.sessions, key)
	h.m.Unlock()
}

func (h *HTTPD) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")

		user, key, err := h.authenticateRequest(r)
		if err != nil {
			// Remove stale cookies when possible.
			if r.Header.Get("Cookie") != "" {
				h.clearSessionCookie(w)
			}

			if strings.HasPrefix(r.URL.Path, "/api/") {
				http.Error(w, "authentication required",
					http.StatusUnauthorized)
				return
			}

			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				http.Redirect(w, r, "/login",
					http.StatusSeeOther)
				return
			}

			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}

		// Ensure the session still exists before dispatching.
		// This catches revocation that occurred during user lookup.
		h.m.Lock()
		_, ok := h.sessions[key]
		h.m.Unlock()

		if !ok {
			h.clearSessionCookie(w)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}

		ctx := context.WithValue(r.Context(), userContextKey, user)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (h *HTTPD) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func (h *HTTPD) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if r.Header.Get("Origin") != h.origin {
		http.Error(w, "invalid origin", http.StatusForbidden)
		return
	}

	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		if key, err := sessionKey(cookie.Value); err == nil {
			h.deleteSession(key)
		}
	}

	h.clearSessionCookie(w)

	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (h *HTTPD) revokeUserSessions(userID uuid.UUID) {
	h.m.Lock()
	defer h.m.Unlock()

	for key, session := range h.sessions {
		if session.UserID == userID {
			delete(h.sessions, key)
		}
	}
}

func (h *HTTPD) revokeCredentialSessions(userID uuid.UUID,
	credentialID []byte) {
	h.m.Lock()
	defer h.m.Unlock()

	for key, session := range h.sessions {
		if session.UserID == userID &&
			bytes.Equal(session.CredentialID, credentialID) {
			delete(h.sessions, key)
		}
	}
}

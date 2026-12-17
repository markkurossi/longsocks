//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

// Package userauth implements HTTP UI's user management.
package userauth

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/markkurossi/go-libs/uuid"
	"github.com/markkurossi/longsocks"
)

type User struct {
	ID          uuid.UUID             `json:"-"`
	Handle      []byte                `json:"handle"`
	DisplayName string                `json:"display_name"`
	Status      string                `json:"status"`
	Credentials []webauthn.Credential `json:"credentials,omitempty"`
}

func NewUser(name, status string) (*User, error) {
	id, err := uuid.New()
	if err != nil {
		return nil, err
	}

	handle := make([]byte, 64)
	_, err = rand.Read(handle)
	if err != nil {
		return nil, err
	}

	return &User{
		ID:          id,
		Handle:      handle,
		DisplayName: name,
		Status:      status,
	}, nil
}

func usersDir() string {
	return filepath.Join(longsocks.Dirs.State, "users")
}

func FindByID(id uuid.UUID) (*User, error) {
	users := usersDir()

	data, err := os.ReadFile(filepath.Join(users, id.String()))
	if err != nil {
		return nil, err
	}
	user := new(User)
	err = json.Unmarshal(data, user)
	if err != nil {
		return nil, err
	}

	return user, nil
}

func FindByCredentialID(id []byte) (*User, error) {
	users := usersDir()

	entries, err := os.ReadDir(users)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		data, err := os.ReadFile(filepath.Join(users, entry.Name()))
		if err != nil {
			return nil, err
		}

		var user User
		err = json.Unmarshal(data, &user)
		if err != nil {
			return nil, err
		}
		for _, cred := range user.Credentials {
			if bytes.Equal(cred.ID, id) {
				return &user, nil
			}
		}
	}

	return nil, fmt.Errorf("credential not found")
}

func (user *User) Save() error {
	users := usersDir()

	err := os.MkdirAll(users, 0750)
	if err != nil {
		return err
	}

	data, err := json.Marshal(user)
	if err != nil {
		return err
	}

	return os.WriteFile(filepath.Join(users, user.ID.String()), data, 0660)
}

func (user *User) WebAuthnID() []byte {
	return user.Handle
}

func (user *User) WebAuthnName() string {
	return user.DisplayName
}

func (user *User) WebAuthnDisplayName() string {
	return user.DisplayName
}

func (user *User) WebAuthnCredentials() []webauthn.Credential {
	return user.Credentials
}

type Registration struct {
	User      *User
	ExpiresAt time.Time
	Claimed   bool
}

type Enrollment struct {
	User      *User
	Session   webauthn.SessionData
	ExpiresAt time.Time
	Claimed   bool
}

func NewRegistrationToken() (string, [32]byte, error) {
	var raw [32]byte

	_, err := rand.Read(raw[:])
	if err != nil {
		return "", [32]byte{}, err
	}

	token := base64.RawURLEncoding.EncodeToString(raw[:])
	hash := sha256.Sum256(raw[:])

	return token, hash, nil
}

//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package userauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"time"

	"github.com/markkurossi/go-libs/uuid"
)

type User struct {
	ID          uuid.UUID `json:"-"`
	Handle      []byte    `json:"handle"`
	DisplayName string    `json:"display_name"`
	Status      string    `json:"status"`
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

type Registration struct {
	User      *User
	ExpiresAt time.Time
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

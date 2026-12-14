//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package userauth

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestNewUser(t *testing.T) {
	user, err := NewUser("mtr", "active")
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(user)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("user: %v\n", string(data))
}

func TestRegistrationToken(t *testing.T) {
	token, hash, err := NewRegistrationToken()
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("token : %v\n", token)
	fmt.Printf("hash  : %x\n", hash)
}

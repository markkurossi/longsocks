//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

//go:build !linux && !freebsd

package longsocks

// Default paths.
const (
	EtcDir   = "/etc/longsocks"
	StateDir = "/var/lib/longsocks"
	RunDir   = "/run/longsocks"
)

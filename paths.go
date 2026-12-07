//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package longsocks

import (
	"path/filepath"
)

const (
	IPCListener = RunDir + "/longsocks.sock"

	PrivateKeyName       = "proxy.key"
	CertificateName      = "proxy.crt"
	DialdPrivateKeyName  = "diald.key"
	DialdCertificateName = "diald.crt"
)

type ConfigDirs struct {
	Etc   string
	State string
	Run   string
}

var Dirs = &ConfigDirs{
	Etc:   EtcDir,
	State: StateDir,
	Run:   RunDir,
}

func ConfigFile(file string) string {
	return filepath.Join(Dirs.Etc, file)
}

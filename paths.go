//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package longsocks

import (
	"os"
	"path/filepath"
)

const (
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

func (cd *ConfigDirs) Mkdirs() error {
	if err := os.MkdirAll(cd.Etc, 0755); err != nil {
		return err
	}
	if err := os.MkdirAll(cd.State, 0755); err != nil {
		return err
	}
	return nil
}

func (cd *ConfigDirs) ConfigFile(file string) string {
	return filepath.Join(cd.Etc, file)
}

func (cd *ConfigDirs) Socket() string {
	return filepath.Join(cd.Run, "longsocks.sock")
}

var (
	DefaultDirs = &ConfigDirs{
		Etc:   "/usr/local/etc/longsocks",
		State: "/var/db/longsocks",
		Run:   "/var/run/longsocks",
	}
	FreeBSDDirs = &ConfigDirs{
		Etc:   "/usr/local/etc/longsocks",
		State: "/var/db/longsocks",
		Run:   "/var/run/longsocks",
	}
	LinuxDirs = &ConfigDirs{
		Etc:   "/etc/longsocks",
		State: "/var/lib/longsocks",
		Run:   "/run/longsocks",
	}
)

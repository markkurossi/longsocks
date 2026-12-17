//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

// Package longsocks implements a SOCKS5 reverse proxy that provides
// access to private machines through long-lived outbound tunnels.
package longsocks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/markkurossi/longsocks/sysinfo"
	"github.com/pelletier/go-toml/v2"
)

type Config struct {
	Longsocksd struct {
		Hostname        string
		Port            int
		CertificateFile string `toml:"certificate_file"`
		PrivateKeyFile  string `toml:"private_key_file"`
		Certificate     struct {
			Country        []string `toml:"country"`
			Organization   []string `toml:"organization"`
			CommonName     string   `toml:"common_name"`
			HostCommonName string   `toml:"host_common_name"`
		} `toml:"certificate"`
		Socks struct {
			Listen string `toml:"listen"`
		}
		HTTP struct {
			Listen string `toml:"listen"`

			ACME struct {
				Email   string `toml:"email"`
				Listen  string `toml:"listen"`
				Staging bool   `toml:"staging"`
			}
		}
		WebAuthn struct {
			RPID string `toml:"rpid"`
			Name string `toml:"name"`
		}
	}
	Diald struct {
		CA              string `toml:"ca"`
		CertificateFile string `toml:"certificate_file"`
		PrivateKeyFile  string `toml:"private_key_file"`
		AllowedPorts    []int  `toml:"allowed_ports"`
	}
}

func (cfg *Config) WebAuthnOrigin() string {
	addr := cfg.Longsocksd.HTTP.Listen

	url := "https://"

	idx := strings.LastIndex(addr, ":")
	if idx == 0 {
		url += cfg.Longsocksd.Hostname + addr
	} else {
		url += addr
	}

	return url
}

func Parse(data []byte) (*Config, error) {
	var cfg Config

	decoder := toml.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	err := decoder.Decode(&cfg)
	if err != nil {
		var strictErr *toml.StrictMissingError
		if errors.As(err, &strictErr) {
			fmt.Println(strictErr.String())
		}
		fmt.Printf("err: %#v\n", err)
		return nil, fmt.Errorf("parse error: %w", err)
	}

	return &cfg, nil
}

func LoadConfig(name string) (*Config, error) {
	f, err := os.Open(Dirs.ConfigFile(name))
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}

	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%v: %w", name, err)
	}

	return cfg, nil
}

func PrintHostInfo() error {
	ctx := context.Background()
	h, err := sysinfo.Host(ctx)
	if err != nil {
		return err
	}
	temp, err := sysinfo.Temperature(ctx)
	if err != nil {
		return err
	}

	fmt.Printf("OS                 : %v\n", h.OS)
	fmt.Printf("Distribution       : %v\n", h.Distribution)
	fmt.Printf("Version            : %v\n", h.Version)
	fmt.Printf("Arch               : %v\n", h.Arch)
	fmt.Printf("KernelVersion      : %v\n", h.KernelVersion)
	fmt.Printf("KernelArch         : %v\n", h.KernelArch)
	fmt.Printf("DistributionFamily : %v\n", h.DistributionFamily)

	if temp != nil {
		fmt.Printf("CPUTemperature     : %.3f°C (%v)\n",
			temp.Celsius, temp.Sensor)
	}

	fmt.Printf("config directory   : %v\n", Dirs.Etc)
	fmt.Printf("state directory    : %v\n", Dirs.State)

	return nil
}

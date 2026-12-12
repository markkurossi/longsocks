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
	"errors"
	"fmt"
	"io"
	"os"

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
			Listen string
		}
		HTTP struct {
			Listen string
		}
	}
	Diald struct {
		CA              string `toml:"ca"`
		CertificateFile string `toml:"certificate_file"`
		PrivateKeyFile  string `toml:"private_key_file"`
		AllowedPorts    []int  `toml:"allowed_ports"`
	}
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

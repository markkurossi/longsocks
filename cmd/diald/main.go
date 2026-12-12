//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"path/filepath"
	"time"

	"github.com/markkurossi/longsocks"
	"github.com/markkurossi/longsocks/sysinfo"
)

const (
	dialdConfig = "diald.toml"
)

var (
	bo          = binary.BigEndian
	newStateDir bool
	config      *longsocks.Config
	identity    *longsocks.Identity

	version   = "dev"
	gitCommit = "unknown"
)

func main() {
	cfgDir := flag.String("config", longsocks.Dirs.Etc, "config file directory")
	stateDir := flag.String("state-dir", longsocks.Dirs.State,
		"directory for persistent state")
	hostInfo := flag.Bool("host-info", false, "print host information")
	flag.Parse()

	var err error

	longsocks.Dirs.Etc = filepath.Clean(*cfgDir)
	if *stateDir != longsocks.Dirs.State {
		newStateDir = true
		longsocks.Dirs.State = filepath.Clean(*stateDir)
	}
	if *hostInfo {
		err = printHostInfo()
		if err != nil {
			log.Fatal(err)
		}
		return
	}

	if len(flag.Args()) == 0 {
		loadConfig()
		err = run()
		log.Fatal(err)
		log.Printf("diald terminated")
	} else {
		err = processCommands(flag.Args())
		if err != nil {
			log.Fatal(err)
		}
	}
}

func printHostInfo() error {
	ctx := context.Background()
	h, err := sysinfo.Host(ctx)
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
	fmt.Printf("config directory   : %v\n", longsocks.Dirs.Etc)
	fmt.Printf("state directory    : %v\n", longsocks.Dirs.State)

	return nil
}

func loadConfig() {
	var err error
	config, err = longsocks.LoadConfig(dialdConfig)
	if err != nil {
		log.Fatalf("failed to load config: %v", err)
	}
	if newStateDir {
		config.Diald.PrivateKeyFile =
			filepath.Join(longsocks.Dirs.State, longsocks.DialdPrivateKeyName)
		config.Diald.CertificateFile =
			filepath.Join(longsocks.Dirs.State, longsocks.DialdCertificateName)
	}
}

func run() error {
	var err error

	log.Printf("loading identity %v", config.Diald.PrivateKeyFile)
	identity, err = longsocks.LoadIdentity(config.Diald.PrivateKeyFile,
		config.Diald.CertificateFile)
	if err != nil {
		return err
	}
	log.Printf("identity %v", identity.Cert.DNSNames)
	log.Printf("signature algorithm: %v\n", identity.Cert.SignatureAlgorithm)
	log.Printf("publickey algorithm: %v\n", identity.PublicKeyAlgorithm())

	rootCAs, err := getCACertificates()
	if err != nil {
		return err
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{identity.TLSCertificate()},
		RootCAs:      rootCAs,
		MinVersion:   tls.VersionTLS12,
		ServerName:   config.Longsocksd.Hostname,
	}

	dialer := &tls.Dialer{
		Config: tlsConfig,
	}
	addr := fmt.Sprintf("%v:%v", config.Longsocksd.Hostname,
		config.Longsocksd.Port)

	delay := 1 * time.Second

	for {
		log.Printf("dialing %v", addr)
		conn, err := dialer.Dial("tcp", addr)
		if err != nil {
			log.Printf("dial failed: %v", err)
			delay *= 2
			if delay > 64*time.Second {
				delay = 64 * time.Second
			}
		} else {
			log.Printf("diald connected")
			err = processControl(conn, dialer, addr)
			if err != nil {
				log.Printf("diald connection terminated: %v", err)
			} else {
				log.Printf("diald disconnected")
			}
			delay = 1 * time.Second
		}

		sleep := time.Duration(rand.Float64() * float64(delay))

		log.Printf("retrying in %v (backoff %v)", sleep, delay)
		time.Sleep(sleep)
	}
}

func getCACertificates() (*x509.CertPool, error) {
	certPool := x509.NewCertPool()

	if !certPool.AppendCertsFromPEM([]byte(config.Diald.CA)) {
		return nil, fmt.Errorf("invalid CA certificate")
	}

	return certPool, nil
}

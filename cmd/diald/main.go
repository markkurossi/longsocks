//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package main

import (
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
		err = longsocks.PrintHostInfo()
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

	// Start localnet listener.
	go localnet()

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

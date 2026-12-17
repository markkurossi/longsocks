//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package main

import (
	"encoding/binary"
	"flag"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/markkurossi/longsocks"
	"github.com/markkurossi/longsocks/ipthrottle"
	"github.com/markkurossi/longsocks/log"
)

var (
	bo        = binary.BigEndian
	config    *longsocks.Config
	identity  *longsocks.Identity
	throttler *ipthrottle.Throttler

	version   = "dev"
	gitCommit = "unknown"
)

func main() {
	cfgDir := flag.String("config", longsocks.Dirs.Etc, "config file directory")
	stateDir := flag.String("state-dir", longsocks.Dirs.State,
		"directory for persistent state")
	socket := flag.String("socket", longsocks.Dirs.Socket(),
		"control socket path")
	hostInfo := flag.Bool("host-info", false, "print host information")
	flag.Parse()

	longsocks.Dirs.Etc = filepath.Clean(*cfgDir)

	var newStateDir bool
	if *stateDir != longsocks.Dirs.State {
		newStateDir = true
		longsocks.Dirs.State = filepath.Clean(*stateDir)
	}
	if *hostInfo {
		err := longsocks.PrintHostInfo()
		if err != nil {
			log.Fatal(err)
		}
		return
	}

	throttler = ipthrottle.New(ipthrottle.Config{
		Threshold: 10,
		Timeout:   time.Minute,
	})

	var err error

	config, err = longsocks.LoadConfig("longsocksd.toml")
	if err != nil {
		log.Fatalf("failed to load config: %v", err)
	}
	if newStateDir {
		config.Longsocksd.PrivateKeyFile =
			filepath.Join(*stateDir, longsocks.PrivateKeyName)
		config.Longsocksd.CertificateFile =
			filepath.Join(*stateDir, longsocks.CertificateName)
	}

	identity, err = longsocks.LoadIdentity(config.Longsocksd.PrivateKeyFile,
		config.Longsocksd.CertificateFile)
	if os.IsNotExist(err) {
		log.Infof("creating identity %v", config.Longsocksd.CertificateFile)
		identity, err = longsocks.CreateIdentity(config)
		if err != nil {
			log.Fatalf("failed to create identity: %v", err)
		}
	} else {
		log.Infof("loaded identity %v", config.Longsocksd.CertificateFile)
	}
	log.Infof("signature algorithm: %v\n", identity.Cert.SignatureAlgorithm)
	log.Infof("publickey algorithm: %v\n", identity.PublicKeyAlgorithm())

	var wg sync.WaitGroup

	ipc, err := NewIPCServer(*socket)
	if err != nil {
		log.Fatal(err)
	}
	wg.Go(ipc.Run)

	ctrl, err := NewControlListener(identity)
	if err != nil {
		log.Fatal(err)
	}
	wg.Go(ctrl.Run)

	socks, err := NewSocksServer()
	if err != nil {
		log.Fatal(err)
	}
	wg.Go(socks.Run)

	if len(config.Longsocksd.HTTP.Listen) > 0 {
		httpd, err := NewHTTPD()
		if err != nil {
			log.Fatal(err)
		}
		wg.Go(httpd.Run)
	}

	wg.Wait()
}

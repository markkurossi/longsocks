//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package main

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"syscall"
	"time"

	"github.com/markkurossi/longsocks"
	"github.com/markkurossi/longsocks/control"
)

var (
	bo = binary.BigEndian
)

func main() {
	localnet := flag.Bool("l", false, "localnet discovery")
	daemon := flag.Bool("d", false, "daemon control")
	hostInfo := flag.Bool("host-info", false, "print host information")
	socket := flag.String("socket", longsocks.Dirs.Socket(),
		"control socket path")
	flag.Parse()

	if *hostInfo {
		err := longsocks.PrintHostInfo()
		if err != nil {
			log.Fatal(err)
		}
		return
	}

	if *localnet {
		err := discoverLocalnet()
		if err != nil {
			log.Fatal(err)
		}
	}

	if *daemon {
		err := daemonControl(*socket, flag.Args())
		if err != nil {
			log.Fatal(err)
		}
	}
}

func discoverLocalnet() error {
	addr, err := net.ResolveUDPAddr("udp", "255.255.255.255:8103")
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return err
	}
	defer conn.Close()

	// Enable UDP broadcast.
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}

	var sockErr error
	err = raw.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET,
			syscall.SO_BROADCAST, 1)
	})
	if err != nil {
		return err
	}
	if sockErr != nil {
		return sockErr
	}

	req := control.LocalnetReq{
		Magic: control.LocalnetReqMagic,
	}
	_, err = rand.Read(req.Cookie[:])
	if err != nil {
		return err
	}
	hash := sha256.Sum256(req.Cookie[:])

	data, err := longsocks.Marshal(req)
	if err != nil {
		return err
	}
	_, err = conn.WriteToUDP(data, addr)
	if err != nil {
		return err
	}

	deadline := time.Now().Add(500 * time.Millisecond)

	buf := make([]byte, 65536)

	for time.Now().Before(deadline) {
		conn.SetReadDeadline(deadline)
		n, clientAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		if n < 4 {
			log.Printf("truncated message from %v", clientAddr)
			continue
		}
		magic := bo.Uint32(buf)
		if magic != control.LocalnetRespMagic {
			log.Printf("invalid magic %04x from %v", magic, clientAddr)
			continue
		}
		var resp control.LocalnetResp

		_, err = longsocks.UnmarshalFrom(buf[:n], &resp)
		if err != nil {
			log.Printf("invalid packet from %v:\n%s",
				clientAddr, hex.Dump(buf[:n]))
			continue
		}

		cert, err := x509.ParseCertificate(resp.Certificate)
		if err != nil {
			log.Printf("invalid certificate from %v: %v", clientAddr, err)
			continue
		}
		// XXX verify certificate against CA certificate.

		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			log.Printf("invalid public key %T from %v",
				cert.PublicKey, clientAddr)
			continue
		}
		if ecdsa.VerifyASN1(pub, hash[:], resp.Signature) {
			log.Printf("%v: %v", clientAddr, cert.DNSNames)
		}
	}

	return nil
}

func daemonControl(socket string, args []string) error {
	conn, err := net.Dial("unix", socket)
	if err != nil {
		return err
	}
	req, err := longsocks.Marshal(args)
	if err != nil {
		return err
	}
	var buf [4]byte

	longsocks.BO.PutUint32(buf[:], uint32(len(req)))
	_, err = conn.Write(buf[:])
	if err != nil {
		return err
	}
	_, err = conn.Write(req)
	if err != nil {
		return err
	}

	_, err = conn.Read(buf[:])
	if err != nil {
		return err
	}
	l := int(longsocks.BO.Uint32(buf[:]))
	resp := make([]byte, l)
	_, err = conn.Read(resp)
	if err != nil {
		return err
	}

	var values []string
	n, err := longsocks.UnmarshalFrom(resp, &values)
	if err != nil {
		return err
	}
	if n != l {
		return fmt.Errorf("unmarshal: %v vs. %v", n, l)
	}
	if len(values) < 2 {
		return fmt.Errorf("unexpected result: %v", values)
	}
	switch values[0] {
	case "OK":
		switch values[1] {
		case "host-init":
			fmt.Printf(`Init diald by using one of the following  methods:

1) Save this configuration file to host at /usr/local/etc/longsocksd/diald.toml:

----------------------------------------------------------------------
%s----------------------------------------------------------------------

   and run the following command at the host:

----------------------------------------------------------------------
%s
----------------------------------------------------------------------

2) Or configure and init diald by running this command at the diald host:

----------------------------------------------------------------------
%s
----------------------------------------------------------------------
`,
				values[2], values[3], values[4])

		case "user-init":
			fmt.Printf(`
Complete the user regisration by opening this URL on your browser:

%v

`,
				values[2])

		case "list":
			for idx, v := range values[2:] {
				fmt.Printf("%v:\t%v\n", idx, v)
			}
		}

	default:
		return fmt.Errorf("%v", values)
	}

	return nil
}

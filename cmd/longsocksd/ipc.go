//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/markkurossi/longsocks"
	"github.com/markkurossi/longsocks/log"
	"github.com/markkurossi/longsocks/userauth"
)

var (
	pendingM           sync.Mutex
	pendingEnrollments = make(map[[32]byte]*userauth.Enrollment)
	pendingUsers       = make(map[[32]byte]*userauth.Registration)
)

// IPC defines the local control IPC server.
type IPC struct {
	listener net.Listener
}

// NewIPCServer creates a new IPC server
func NewIPCServer(path string) (*IPC, error) {
	os.RemoveAll(path)
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}

	return &IPC{
		listener: listener,
	}, nil
}

// Run processes the control IPC connections.
func (ipc *IPC) Run() {
	for {
		conn, err := ipc.listener.Accept()
		if err != nil {
			log.Infof("IPC accept: %v", err)
			continue
		}

		c := &IPCConnection{
			conn: conn,
		}

		go c.msgLoop()
	}
}

// IPCConnection implements a control IPC connection.
type IPCConnection struct {
	conn net.Conn
}

func (c *IPCConnection) msgLoop() {
	err := c.processMessages()
	if err != nil {
		log.Errorf("IPC: %v", err)
	}
	c.conn.Close()
}

func (c *IPCConnection) processMessages() error {
	var buf [4]byte

	var data []byte

	for {
		_, err := c.conn.Read(buf[:4])
		if err != nil {
			if err != io.EOF {
				return err
			}
			return nil
		}
		l := int(bo.Uint32(buf[:4]))
		if l > len(data) {
			data = make([]byte, l)
		}
		_, err = c.conn.Read(data[:l])
		if err != nil {
			return err
		}

		var args []string
		n, err := longsocks.UnmarshalFrom(data[:l], &args)
		if err != nil {
			return err
		}
		if n != l {
			return fmt.Errorf("IPC stream out of sync: %v vs. %v", n, l)
		}
		log.Infof("args: %v", args)

		var responseValues []string

		result, err := processCommand(args)
		if err != nil {
			responseValues = []string{"ERROR", err.Error()}
		} else {
			responseValues = append(responseValues, "OK")
			responseValues = append(responseValues, result...)
		}

		response, err := longsocks.Marshal(responseValues)
		if err != nil {
			return err
		}
		longsocks.BO.PutUint32(buf[:], uint32(len(response)))
		_, err = c.conn.Write(buf[:])
		if err != nil {
			return err
		}
		_, err = c.conn.Write(response)
		if err != nil {
			return err
		}
	}
}

var (
	dialdConfig = `# Diald config for {{.Hostname}}

[longsocksd]

hostname = "{{.LongsocksdHostname}}"
port = {{.LongsocksdPort}}

[diald]

ca = """
{{.CACertificate}}"""

certificate_file = "{{.StateDir}}/diald.crt"
private_key_file = "{{.StateDir}}/diald.key"
allowed_ports = [22]
`
	dialdTmpl = template.Must(template.New("diald.conf").Parse(dialdConfig))

	hostInitCmd  = `diald init {{.ID}}`
	hostInitTmpl = template.Must(template.New("diald.init").Parse(hostInitCmd))

	hostRemoteInitCmd  = `diald remote-init {{.LongsocksdHostname}}:{{.LongsocksdPort}} {{.RemoteID}} {{.CertFingerprint}}`
	hostRemoteInitTmpl = template.Must(template.New("diald.remote.init").
				Parse(hostRemoteInitCmd))
)

func processCommand(args []string) ([]string, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("no command")
	}
	switch args[0] {
	case "host-init":
		if len(args) != 2 {
			return nil, fmt.Errorf("usage: %v hostname", args[0])
		}
		host, err := NewRegistration(args[1])
		if err != nil {
			return nil, err
		}

		id := host.ID
		var remoteID string

		idParts := strings.Split(id, "-")
		if len(idParts) == 5 {
			remoteID = idParts[0]
		} else {
			remoteID = id
		}

		// Compute CA certificate fingerprint.

		key, err := longsocks.ParseHex(idParts[:1])
		if err != nil {
			return nil, fmt.Errorf("invalid registration ID: %w", err)
		}
		mac := hmac.New(sha256.New, key)
		mac.Write(identity.Cert.Raw)
		hmac := mac.Sum(nil)

		fingerprint := fmt.Sprintf("%X", hmac[:4])

		var values = struct {
			ID                 string
			LongsocksdHostname string
			RemoteID           string
			CertFingerprint    string
			LongsocksdPort     int
		}{
			ID:                 id,
			LongsocksdHostname: config.Longsocksd.Hostname,
			LongsocksdPort:     config.Longsocksd.Port,
			RemoteID:           remoteID,
			CertFingerprint:    fingerprint,
		}

		config, err := makeDialdConfig(host, "")
		if err != nil {
			return nil, err
		}

		var cmd bytes.Buffer
		err = hostInitTmpl.Execute(&cmd, values)
		if err != nil {
			return nil, err
		}

		var cmd2 bytes.Buffer
		err = hostRemoteInitTmpl.Execute(&cmd2, values)
		if err != nil {
			return nil, err
		}

		return []string{
			"host-init",
			string(config),
			cmd.String(),
			cmd2.String(),
		}, nil

	case "user-init":
		if len(args) != 2 {
			return nil, fmt.Errorf("usage: %v displayname", args[0])
		}
		user, err := userauth.NewUser(args[1], "pending")
		if err != nil {
			return nil, err
		}
		token, hash, err := userauth.NewRegistrationToken()
		if err != nil {
			return nil, err
		}
		pendingM.Lock()
		pendingUsers[hash] = &userauth.Registration{
			User:      user,
			ExpiresAt: time.Now().Add(15 * time.Minute),
		}
		pendingM.Unlock()

		port := config.Longsocksd.HTTP.Listen
		idx := strings.Index(port, ":")
		if idx >= 0 {
			port = port[idx+1:]
		}

		return []string{
			"user-init",
			fmt.Sprintf("%s/enroll#%v", config.WebAuthnOrigin(), token),
		}, nil

		return nil, fmt.Errorf("user-init not implemented yet")

	case "ls", "list":
		dialdsM.Lock()
		defer dialdsM.Unlock()

		result := []string{"list"}
		for k, v := range dialds {
			var id string
			if len(v.ID) != 0 {
				id = v.ID
			}
			value := fmt.Sprintf("%v|%v|mem=%v/%v, swap=%v/%v, temp=%.1f°C",
				k, id,
				v.MemInfo.Available, v.MemInfo.Total,
				v.SwapInfo.Free, v.SwapInfo.Total,
				v.Temperature.Celsius)
			result = append(result, value)
		}

		for k, v := range registrations {
			value := fmt.Sprintf("%v|%v", k, strings.Join(v.Names, ","))
			result = append(result, value)
		}

		return result, nil

	default:
		return nil, fmt.Errorf("unknown command: %v", args[0])
	}
}

func makeDialdConfig(diald *Diald, os string) ([]byte, error) {
	var stateDir string
	switch os {
	case "freebsd":
		stateDir = longsocks.FreeBSDDirs.State
	case "linux":
		stateDir = longsocks.LinuxDirs.State
	default:
		stateDir = longsocks.DefaultDirs.State
	}
	var values = struct {
		Hostname           string
		LongsocksdHostname string
		LongsocksdPort     int
		CACertificate      string
		StateDir           string
	}{
		Hostname:           fmt.Sprintf("%v", diald.Names),
		LongsocksdHostname: config.Longsocksd.Hostname,
		LongsocksdPort:     config.Longsocksd.Port,
		CACertificate:      string(identity.CertPEM()),
		StateDir:           stateDir,
	}

	var config bytes.Buffer
	err := dialdTmpl.Execute(&config, values)
	if err != nil {
		return nil, err
	}

	return config.Bytes(), nil
}

//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package main

import (
	"fmt"
	"net"

	"github.com/markkurossi/longsocks/ipthrottle"
	"github.com/markkurossi/longsocks/log"
	"github.com/markkurossi/longsocks/socks5"
)

// NewSocksServer creates a new SOCKS5 server.
func NewSocksServer() (*socks5.Server, error) {
	return socks5.NewServer(config.Longsocksd.Socks.Listen, socksHandler,
		throttler)
}

func socksHandler(conn net.Conn, cmd socks5.Command, ip net.IP, hostname string,
	port int) error {

	clientIP, ok := ipthrottle.ExtractIP(conn.RemoteAddr())
	if !ok {
		return fmt.Errorf("invalid client IP: %v", conn.RemoteAddr())
	}

	log.Infof("%v: ip=%v, hostname=%v, port=%d", cmd, ip, hostname, port)
	if cmd != socks5.CmdConnect {
		throttler.AddPenalty(clientIP, 100)
		socks5.Response(conn, socks5.ReplyCommandNotSupported, nil, "", 0)
		return fmt.Errorf("command %v not supported", cmd)
	}

	diald, err := LookupHost(ip, hostname)
	if err != nil {
		throttler.AddPenalty(clientIP, 10)
		return err
	}
	if !diald.AllowedPorts[port] {
		throttler.AddPenalty(clientIP, 100)
		socks5.Response(conn, socks5.ReplyConnectionNotAllowed, nil, "", 0)
		return fmt.Errorf("%v: port %v not allowed", diald, port)
	}

	log.Infof("diald: %v", diald)

	diald.ch <- ConnReq{
		IP:       ip,
		Hostname: hostname,
		Port:     port,
		Conn:     conn,
	}
	return nil
}

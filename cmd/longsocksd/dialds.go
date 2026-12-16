//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package main

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/markkurossi/go-libs/uuid"
	"github.com/markkurossi/longsocks/control"
	"github.com/markkurossi/longsocks/log"
	"github.com/markkurossi/longsocks/socks5"
	"github.com/markkurossi/longsocks/sysinfo"
)

var (
	dialdsM       sync.Mutex
	dialds        = make(map[string]*Diald)
	registrations = make(map[string]*Diald)
	appConnReqs   = make(map[string]appConn)
)

type appConn struct {
	diald *Diald
	conn  net.Conn
}

type Diald struct {
	Names          []string                `json:"names"`
	ID             string                  `json:"id"`
	AllowedPorts   map[int]bool            `json:"allowed_ports"`
	AgentInfo      sysinfo.AgentInfo       `json:"agent_info"`
	HostInfo       sysinfo.HostInfo        `json:"host_info"`
	MemInfo        sysinfo.MemInfo         `json:"mem_info"`
	SwapInfo       sysinfo.SwapInfo        `json:"swap_info"`
	Temperature    sysinfo.TemperatureInfo `json:"temperature"`
	ConnectedSince time.Time               `json:"connected_since"`
	LastSeen       time.Time               `json:"last_seen"`
	Healthy        bool                    `json:"healthy"`
	Connections    int                     `json:"connections"`
	BytesIn        uint64                  `json:"bytes_in"`
	BytesOut       uint64                  `json:"bytes_out"`
	ch             chan ConnReq
	conn           net.Conn
}

type ConnReq struct {
	IP       net.IP
	Hostname string
	Port     int
	Conn     net.Conn
}

func (cr ConnReq) String() string {
	if len(cr.Hostname) > 0 {
		return fmt.Sprintf("ConnReq:%v", cr.Hostname)
	}
	return fmt.Sprintf("ConnReq:%v", cr.IP)
}

func (diald *Diald) String() string {
	return fmt.Sprintf("%v", diald.Names[0])
}

func (diald *Diald) Seen() {
	dialdsM.Lock()
	diald.LastSeen = time.Now()
	dialdsM.Unlock()
}

func (diald *Diald) SetHealthy(healthy bool) {
	dialdsM.Lock()
	diald.Healthy = healthy
	dialdsM.Unlock()
}

func (diald *Diald) UpdateTelemetry(mem sysinfo.MemInfo, swap sysinfo.SwapInfo,
	temperature sysinfo.TemperatureInfo) {

	dialdsM.Lock()
	diald.MemInfo = mem
	diald.SwapInfo = swap
	diald.Temperature = temperature
	dialdsM.Unlock()
}

func (diald *Diald) infof(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	log.Infof("%v: %v", diald, msg)
}

func (diald *Diald) errorf(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	log.Errorf("%v: %v", diald, msg)
}

func NewRegistration(hostname string) (*Diald, error) {
	id, err := uuid.New()
	if err != nil {
		return nil, err
	}

	host := &Diald{
		Names: []string{hostname},
		ID:    id.String(),
	}
	idstr := id.String()

	dialdsM.Lock()
	defer dialdsM.Unlock()

	registrations[idstr] = host

	return host, nil
}

func Registration(id string) (*Diald, error) {
	dialdsM.Lock()
	defer dialdsM.Unlock()

	diald, ok := registrations[id]
	if !ok {
		return nil, fmt.Errorf("unknown registration: %v", id)
	}
	diald.ID = ""
	delete(registrations, id)

	return diald, nil
}

func CookieRegistration(cookie []byte) (*Diald, error) {
	prefix := fmt.Sprintf("%X", cookie)

	dialdsM.Lock()
	defer dialdsM.Unlock()

	for id, diald := range registrations {
		if strings.HasPrefix(id, prefix) {
			delete(registrations, diald.ID)
			diald.ID = ""
			return diald, nil
		}
	}

	return nil, fmt.Errorf("unknown cookie: %v", prefix)
}

func NewHost(names []string, conn net.Conn, allowedPorts []int,
	agentInfo sysinfo.AgentInfo, hostInfo sysinfo.HostInfo,
	memInfo sysinfo.MemInfo, swapInfo sysinfo.SwapInfo) {

	now := time.Now()

	diald := &Diald{
		Names:          names,
		ID:             names[0],
		AllowedPorts:   make(map[int]bool),
		AgentInfo:      agentInfo,
		HostInfo:       hostInfo,
		MemInfo:        memInfo,
		SwapInfo:       swapInfo,
		ConnectedSince: now,
		LastSeen:       now,
		ch:             make(chan ConnReq),
		conn:           conn,
	}

	for _, port := range allowedPorts {
		diald.AllowedPorts[port] = true
	}

	dialdsM.Lock()
	for _, name := range names {
		dialds[name] = diald
	}
	dialdsM.Unlock()

	diald.control()

	dialdsM.Lock()
	defer dialdsM.Unlock()

	for _, name := range names {
		d, ok := dialds[name]
		if !ok || d != diald {
			continue
		}
		delete(dialds, name)
	}
}

func LookupHost(ip net.IP, hostname string) (*Diald, error) {
	dialdsM.Lock()
	defer dialdsM.Unlock()

	if len(hostname) > 0 {
		diald, ok := dialds[hostname]
		if !ok {
			return nil, fmt.Errorf("hostname %v is not registered", hostname)
		}
		return diald, nil
	}

	return nil, fmt.Errorf("address %v is not registered", ip)
}

func NewAppConnReq(diald *Diald, conn net.Conn) (string, error) {
	id, err := uuid.New()
	if err != nil {
		return "", err
	}
	idstr := id.String()

	dialdsM.Lock()
	defer dialdsM.Unlock()

	appConnReqs[idstr] = appConn{
		diald: diald,
		conn:  conn,
	}

	return idstr, nil
}

func NewAppConn(conn net.Conn, cookie string) {

	dialdsM.Lock()
	appConn, ok := appConnReqs[cookie]
	delete(appConnReqs, cookie)
	dialdsM.Unlock()

	if !ok {
		log.Errorf("unknown appcon %v", cookie)
		return
	}

	err := socks5.Response(appConn.conn, socks5.ReplySucceeded, nil, "", 0)
	if err != nil {
		log.Errorf("SOCK5 reply error: %v", err)
		appConn.conn.Close()
		conn.Close()
		return
	}

	dialdsM.Lock()
	appConn.diald.Connections++
	dialdsM.Unlock()

	defer func() {
		dialdsM.Lock()
		appConn.diald.Connections--
		dialdsM.Unlock()
	}()

	in, out := control.Relay(appConn.conn, conn)
	dialdsM.Lock()
	appConn.diald.BytesIn += uint64(in)
	appConn.diald.BytesOut += uint64(out)
	dialdsM.Unlock()

	log.Infof("appcon %v closed", cookie)
}

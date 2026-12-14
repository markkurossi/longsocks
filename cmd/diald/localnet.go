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
	"encoding/hex"
	"log"
	"net"

	"github.com/markkurossi/longsocks"
	"github.com/markkurossi/longsocks/control"
)

func localnet() {
	addr, err := net.ResolveUDPAddr("udp", ":8103")
	if err != nil {
		log.Printf("resolve UDP addr: %v", err)
		return
	}
	log.Printf("localnet listener %v", addr)
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		log.Printf("localnet listen: %v", err)
		return
	}
	defer conn.Close()

	buffer := make([]byte, 65536)

	for {
		n, clientAddr, err := conn.ReadFromUDP(buffer)
		if err != nil {
			log.Printf("read: %v", err)
			continue
		}
		if n < 4 {
			log.Printf("truncated packet from %v:\n%s",
				clientAddr, hex.Dump(buffer[:n]))
			continue
		}
		magic := bo.Uint32(buffer)
		if magic != control.LocalnetReqMagic {
			log.Printf("invalid magic %04x from %v", magic, clientAddr)
			continue
		}
		var req control.LocalnetReq

		_, err = longsocks.UnmarshalFrom(buffer[:n], &req)
		if err != nil {
			log.Printf("invalid packet from %v:\n%s",
				clientAddr, hex.Dump(buffer[:n]))
			continue
		}

		log.Printf("localnet discovery from %v", clientAddr)

		hash := sha256.Sum256(req.Cookie[:])
		sig, err := ecdsa.SignASN1(rand.Reader, identity.Priv, hash[:])
		if err != nil {
			log.Printf("sign failed: %v", err)
			continue
		}

		resp := control.LocalnetResp{
			Magic:       control.LocalnetRespMagic,
			Signature:   sig,
			Certificate: identity.Cert.Raw,
		}
		data, err := longsocks.Marshal(resp)
		if err != nil {
			log.Printf("marshal failed: %v", err)
			continue
		}

		_, err = conn.WriteToUDP(data, clientAddr)
		if err != nil {
			log.Printf("write failed: %v", err)
		}
	}
}

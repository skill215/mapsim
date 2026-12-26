// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Fixed synthetic qualification endpoints, transport and inter-host checks.
// SPDX-AI-Date: 2026-12-25

//go:build linux && amd64 && d1init

package main

import (
	"bufio"
	"context"
	m3ua "github.com/gomaja/go-m3ua"
	"github.com/gomaja/go-sctp"
	"net/netip"
	"os"
	"time"
)

func peerInput() *bufio.Scanner { return bufio.NewScanner(os.Stdin) }

type nativePeer struct {
	read         func() ([]byte, uint16)
	write        func(uint16, []byte)
	abort, close func()
}

// This file is linked only into the isolated second Guest.
func openPeer() nativePeer {
	addr := func(ip string) *sctp.Addr { return &sctp.Addr{IPs: []netip.Addr{netip.MustParseAddr(ip)}, Port: 2905} }
	cfg := sctp.Config{}
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	c, e := cfg.Dial(ctx, "sctp4", addr("10.97.0.2"), addr("10.97.0.1"))
	must(e)
	must(c.SetDeadline(time.Now().Add(180 * time.Second)))
	return nativePeer{
		read: func() ([]byte, uint16) {
			b, i, e := c.ReadMsg(65536)
			must(e)
			check(i.PPID == m3ua.M3UAPPID, "wrong PPID")
			return b, i.Stream
		},
		write: func(stream uint16, b []byte) {
			n, e := c.SendMsg(b, sctp.SendOptions{Info: &sctp.SndInfo{Stream: stream, PPID: m3ua.M3UAPPID}})
			must(e)
			check(n == len(b), "short message")
		},
		abort: func() { must(c.Abort()) }, close: func() { c.Close() },
	}
}

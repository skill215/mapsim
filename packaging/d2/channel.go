// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Optional single-peer UNIX channel, frame policy and gated activation.
// SPDX-AI-Date: 2026-12-25

//go:build linux && amd64

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	channelSchema = "mapsim.channel.v1"
	guestMAC      = "52:54:00:00:01:01"
	maxFrame      = 1514
)

type medium struct {
	Schema string `json:"schema"`
	Guest  string `json:"guestMAC"`
	Peer   string `json:"peerMAC"`
}

func external(mac string) (*medium, error) {
	addr, err := net.ParseMAC(mac)
	if err != nil || len(addr) != 6 || addr.String() != mac || addr[0]&1 != 0 || bytes.Equal(addr, make([]byte, 6)) || mac == guestMAC {
		return nil, errors.New("expected a distinct canonical unicast peer MAC")
	}
	return &medium{channelSchema, guestMAC, mac}, nil
}

type station struct {
	mac     net.HardwareAddr
	address netip.AddrPort
}

func stations(p plan) (station, station) {
	local, err := net.ParseMAC(guestMAC)
	must(err)
	remote, err := net.ParseMAC(p.Channel.Peer)
	must(err)
	return station{local, p.Local}, station{remote, p.Remote}
}

var broadcast = []byte{255, 255, 255, 255, 255, 255}
var zeroMAC = make([]byte, 6)

// The channel carries complete IPv4 headers without checksum offload.
func headerChecksum(ip []byte) uint16 {
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// Admit only the provisioned pair. The Guest retains all SCTP and MAP checks.
func permitted(frame []byte, from, to station) bool {
	if len(frame) < 14 || len(frame) > maxFrame || !bytes.Equal(frame[6:12], from.mac) {
		return false
	}
	unicast := bytes.Equal(frame[:6], to.mac)
	src, dst := from.address.Addr().As4(), to.address.Addr().As4()
	body := frame[14:]
	word := binary.BigEndian.Uint16
	switch word(frame[12:]) {
	case 0x0806:
		if !validPadding(body, 28) || word(body) != 1 || word(body[2:]) != 0x0800 || body[4] != 6 || body[5] != 4 ||
			!bytes.Equal(body[8:14], from.mac) || !bytes.Equal(body[14:18], src[:]) || !bytes.Equal(body[24:28], dst[:]) {
			return false
		}
		target := bytes.Equal(body[18:24], to.mac)
		switch word(body[6:]) {
		case 1:
			return (unicast || bytes.Equal(frame[:6], broadcast)) && (target || bytes.Equal(body[18:24], zeroMAC))
		case 2:
			return unicast && target
		}
	case 0x0800:
		if !unicast || len(body) < 36 || body[0] != 0x45 || body[8] == 0 || body[9] != 132 || word(body[6:])&0xbfff != 0 {
			return false
		}
		n := int(word(body[2:]))
		return n >= 36 && headerChecksum(body) == 0 && validPadding(body, n) && bytes.Equal(body[12:16], src[:]) && bytes.Equal(body[16:20], dst[:]) &&
			word(body[20:]) == from.address.Port() && word(body[22:]) == to.address.Port()
	}
	return false
}
func validPadding(body []byte, n int) bool {
	if len(body) == n {
		return true
	}
	if len(body) != 46 || n >= 46 {
		return false
	}
	for _, v := range body[n:] {
		if v != 0 {
			return false
		}
	}
	return true
}

// Recheck the path and inode immediately before connecting. The private
// directory is pinned through its FD and never written by this process.
type endpointSocket struct {
	dir      *os.File
	path     string
	identity os.FileInfo
}

func private(info os.FileInfo, mode os.FileMode) bool {
	if info == nil || info.Mode() != mode {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid())
}

// Inspect the pinned directory itself. Native and container startup use
// the same single-entry contract, including at explicit activation.
func dedicated(dir *os.File) bool {
	info, err := dir.Stat()
	if err != nil || !private(info, os.ModeDir|0700) {
		return false
	}
	if _, err := dir.Seek(0, io.SeekStart); err != nil {
		return false
	}
	names, err := dir.Readdirnames(2)
	return err == nil && len(names) == 1 && names[0] == "peer.sock"
}

func pinSocket(dir string) (*endpointSocket, error) {
	rejected := errors.New("expected a private same-user channel directory and peer.sock")
	clean, err := filepath.EvalSymlinks(dir)
	if err != nil || !filepath.IsAbs(dir) || dir != clean {
		return nil, rejected
	}
	fd, err := syscall.Open(dir, syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_RDONLY, 0)
	if err != nil {
		return nil, rejected
	}
	f := os.NewFile(uintptr(fd), "channel")
	if !dedicated(f) {
		f.Close()
		return nil, rejected
	}
	path := filepath.Join("/proc/self/fd", strconv.Itoa(fd), "peer.sock")
	info, err := os.Lstat(path)
	if err != nil || !private(info, os.ModeSocket|0600) {
		f.Close()
		return nil, rejected
	}
	return &endpointSocket{f, path, info}, nil
}
func (s *endpointSocket) dial() (net.Conn, error) {
	bad := errors.New("channel identity or connection refused")
	info, err := os.Lstat(s.path)
	if err != nil || !private(info, os.ModeSocket|0600) || !os.SameFile(s.identity, info) || !dedicated(s.dir) {
		return nil, bad
	}
	conn, err := net.DialTimeout("unix", s.path, 3*time.Second)
	if err != nil {
		return nil, bad
	}
	raw, err := conn.(*net.UnixConn).SyscallConn()
	var peer *syscall.Ucred
	if err == nil {
		err = raw.Control(func(fd uintptr) { peer, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
	}
	after, e := os.Lstat(s.path)
	if err != nil || peer == nil || peer.Uid != uint32(os.Geteuid()) || e != nil || !private(after, os.ModeSocket|0600) || !os.SameFile(info, after) || !dedicated(s.dir) {
		conn.Close()
		return nil, bad
	}
	return conn, nil
}

type channel struct {
	socket        *endpointSocket
	guest, wire   net.Conn
	local, remote station
	phase         string
	reason        string
	mu            sync.Mutex
	workers       sync.WaitGroup
	rx, tx        atomic.Uint64
}

func newChannel(p plan, path string) (*channel, *os.File) {
	socket, err := pinSocket(path)
	must(err)
	local, remote := stations(p)
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		socket.dir.Close()
		must(err)
	}
	one := os.NewFile(uintptr(fds[0]), "qemu")
	two := os.NewFile(uintptr(fds[1]), "adapter")
	guest, err := net.FileConn(two)
	two.Close()
	if err != nil {
		socket.dir.Close()
		one.Close()
		must(err)
	}
	return &channel{socket: socket, local: local, remote: remote, guest: guest, phase: "closed"}, one
}
func (g *channel) close() {
	g.mu.Lock()
	g.phase = "stopped"
	if g.wire != nil {
		g.wire.Close()
	}
	g.guest.Close()
	g.socket.dir.Close()
	g.mu.Unlock()
	g.workers.Wait()
}

func (g *channel) open() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.phase != "closed" {
		return 409
	}
	conn, err := g.socket.dial()
	if err != nil {
		g.phase = "lost"
		g.reason = "connect"
		return 503
	}
	g.wire = conn
	g.phase = "open"
	g.workers.Add(2)
	go g.forward(conn, g.guest, g.remote, g.local, &g.rx)
	go g.forward(g.guest, conn, g.local, g.remote, &g.tx)
	return 200
}

func (g *channel) forward(src, dst net.Conn, from, to station, count *atomic.Uint64) {
	defer g.workers.Done()
	failure := relay(src, dst, from, to, count)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.phase == "open" {
		g.phase = "lost"
		g.reason = failure
		g.wire.Close()
		g.guest.Close()
	}
}

func relay(src, dst net.Conn, from, to station, count *atomic.Uint64) string {
	var buf [4 + maxFrame]byte
	for {
		// Idle links are valid. After the first byte finish each frame in
		// bounded time and never allocate based on a peer-supplied length.
		if _, err := io.ReadFull(src, buf[:1]); err != nil {
			return "disconnected"
		}
		if src.SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
			return "io"
		}
		if _, err := io.ReadFull(src, buf[1:4]); err != nil {
			return "truncated"
		}
		n := int(binary.BigEndian.Uint32(buf[:4]))
		if n < 14 || n > maxFrame {
			return "length"
		}
		if _, err := io.ReadFull(src, buf[4:n+4]); err != nil {
			return "truncated"
		}
		if !permitted(buf[4:n+4], from, to) {
			return "policy"
		}
		if src.SetReadDeadline(time.Time{}) != nil || dst.SetWriteDeadline(time.Now().Add(5*time.Second)) != nil {
			return "io"
		}
		if size, err := dst.Write(buf[:n+4]); err != nil || size != n+4 {
			return "disconnected"
		}
		count.Add(1)
	}
}

func (g *channel) status() record {
	g.mu.Lock()
	defer g.mu.Unlock()
	return record{"schema": channelSchema, "phase": g.phase, "received": g.rx.Load(), "transmitted": g.tx.Load(), "reason": g.reason}
}
func (g *channel) control(c command) (int, record) {
	if c.Path == "channel" || c.Path == "channel/open" {
		if g == nil {
			return 404, record{"code": "no_channel"}
		}
		if c.Path == "channel/open" {
			if code := g.open(); code != 200 {
				return code, record{"code": "channel_unavailable"}
			}
		}
		return 200, g.status()
	}
	if g != nil && (c.Path == "preflight" || c.Path == "commands/submit" || c.Generation != nil) && g.status()["phase"] != "open" {
		return 503, record{"code": "channel_unavailable"}
	}
	return 0, nil
}

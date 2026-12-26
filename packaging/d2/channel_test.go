// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Socket identity, channel gating, bounded framing and directional allow-list tests.
// SPDX-AI-Date: 2026-12-25

//go:build linux && amd64

package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func testTransport() plan {
	m, err := external("52:54:00:00:01:02")
	must(err)
	return plan{Channel: m, Local: netip.MustParseAddrPort("10.97.0.1:8411"), Remote: netip.MustParseAddrPort("10.97.0.2:2905")}
}

// The following frames are exclusively in-memory filter fixtures.
func frame(src, dst station, arp bool) []byte {
	data := make([]byte, 60)
	copy(data, dst.mac)
	copy(data[6:], src.mac)
	a, b := src.address.Addr().As4(), dst.address.Addr().As4()
	if arp {
		copy(data, broadcast)
		copy(data[12:], []byte{8, 6, 0, 1, 8, 0, 6, 4, 0, 1})
		copy(data[22:], src.mac)
		copy(data[28:], a[:])
		copy(data[38:], b[:])
	} else {
		copy(data[12:], []byte{8, 0, 0x45, 0, 0, 36})
		data[22], data[23] = 32, 132
		copy(data[26:], a[:])
		copy(data[30:], b[:])
		binary.BigEndian.PutUint16(data[24:], headerChecksum(data[14:34]))
		binary.BigEndian.PutUint16(data[34:], src.address.Port())
		binary.BigEndian.PutUint16(data[36:], dst.address.Port())
	}
	return data
}

func TestChannelPlan(t *testing.T) {
	p := testTransport()
	for _, mac := range []string{"", "none", "52-54-00-00-01-02", "52:54:00:00:01:0F", "00:00:00:00:00:00", guestMAC, "01:00:00:00:00:01", "ff:ff:ff:ff:ff:ff"} {
		if _, err := external(mac); err == nil {
			t.Errorf("accepted %q", mac)
		}
	}
	for _, mac := range []string{"52:54:00:00:01:03", "52:54:00:00:01:04"} {
		next := p
		next.Channel, _ = external(mac)
		if next.approval() == p.approval() {
			t.Fatal("MAC not pinned")
		}
	}
	for _, q := range []command{
		{Method: "GET", Path: "channel", Key: "x"}, {Method: "POST", Path: "channel/open"},
		{Method: "POST", Path: "channel/open", Body: []byte(`{"peer":"x"}`)},
		{Method: "GET", Path: "channel/open"}, {Method: "POST", Path: "channel/open", Match: "x", Body: []byte("{}")},
	} {
		q.ID = "1"
		q.Boot = "b"
		q.Session = "s"
		if _, err := parse(encode(q), "s", "b"); err == nil {
			t.Fatal("invalid channel control", q.Path)
		}
	}
}

func TestOnlyProvisionedFrames(t *testing.T) {
	a, b := stations(testTransport())
	for _, pair := range [][2]station{{a, b}, {b, a}} {
		from, to := pair[0], pair[1]
		for _, arp := range []bool{true, false} {
			raw := frame(from, to, arp)
			if !permitted(raw, from, to) || permitted(raw, to, from) {
				t.Fatal("direction")
			}
			for i := 0; i < 42; i++ {
				if permitted(raw[:i], from, to) {
					t.Fatal("short frame")
				}
			}
			if permitted(append(raw, 0), from, to) {
				t.Fatal("trailing bytes")
			}
			offsets := []int{0, 6, 12, 13, 14, 17, 20, 22, 24, 28, 32, 38, 40, 59}
			if !arp {
				offsets = []int{0, 6, 12, 13, 14, 16, 17, 20, 21, 23, 26, 29, 30, 33, 34, 35, 36, 37, 59}
			}
			for _, i := range offsets {
				changed := bytes.Clone(raw)
				changed[i] ^= 1
				if !arp && (i == 20 || i == 21 || i == 23 || i >= 26 && i < 34) {
					changed[24], changed[25] = 0, 0
					binary.BigEndian.PutUint16(changed[24:], headerChecksum(changed[14:34]))
				}
				if permitted(changed, from, to) {
					t.Errorf("accepted alteration at %d (ARP %t)", i, arp)
				}
			}
			if arp {
				copy(raw, to.mac)
				raw[21] = 2
				copy(raw[32:], to.mac)
				if !permitted(raw, from, to) {
					t.Fatal("expected directed ARP response")
				}
				copy(raw, broadcast)
				if permitted(raw, from, to) {
					t.Fatal("broadcast reply")
				}
			}
		}
	}
}

func TestChannelFraming(t *testing.T) {
	a, b := stations(testTransport())
	for _, tc := range []struct {
		header  int
		payload []byte
		want    string
	}{
		{0, nil, "length"}, {maxFrame + 1, nil, "length"}, {60, nil, "truncated"}, {60, frame(a, b, false), "policy"},
	} {
		src, writer := net.Pipe()
		dst, reader := net.Pipe()
		done := make(chan string, 1)
		var count atomic.Uint64
		go func() { done <- relay(src, dst, b, a, &count); dst.Close(); src.Close() }()
		buf := binary.BigEndian.AppendUint32(nil, uint32(tc.header))
		writer.SetWriteDeadline(time.Now().Add(time.Second))
		writer.Write(append(buf, tc.payload...))
		writer.Close()
		reader.SetReadDeadline(time.Now().Add(time.Second))
		n, err := reader.Read(make([]byte, 1))
		reader.Close()
		if got := <-done; got != tc.want || count.Load() != 0 || n != 0 || err != io.EOF {
			t.Fatalf("forwarded refused frame %s %v", got, err)
		}
	}
}

func TestChannelDirectory(t *testing.T) {
	dir := t.TempDir()
	must(os.Chmod(dir, 0700))
	name := filepath.Join(dir, "peer.sock")
	listen := func() *net.UnixListener {
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: name, Net: "unix"})
		must(err)
		must(os.Chmod(name, 0600))
		t.Cleanup(func() { l.Close() })
		return l
	}
	requireDenied := func(path string) {
		t.Helper()
		s, err := pinSocket(path)
		if err == nil {
			s.dir.Close()
			t.Fatal("accepted unsafe channel")
		}
	}
	requireDenied(dir)
	old := listen()
	extra := filepath.Join(dir, "unrelated")
	must(os.WriteFile(extra, nil, 0600))
	requireDenied(dir)
	must(os.Remove(extra))
	must(os.Chmod(name, 0666))
	requireDenied(dir)
	must(os.Chmod(name, 0600))
	must(os.Chmod(dir, 0755))
	requireDenied(dir)
	must(os.Chmod(dir, 0700))
	alias := filepath.Join(t.TempDir(), "alias")
	must(os.Symlink(dir, alias))
	requireDenied(alias)
	s, err := pinSocket(dir)
	must(err)
	defer s.dir.Close()
	requireClosed := func() {
		t.Helper()
		if c, err := s.dial(); err == nil {
			c.Close()
			t.Fatal("accepted changed channel directory")
		}
	}
	must(os.WriteFile(extra, nil, 0600))
	requireClosed()
	must(os.Remove(extra))
	must(os.Chmod(dir, 0755))
	requireClosed()
	must(os.Chmod(dir, 0700))
	old.SetUnlinkOnClose(false)
	must(os.Remove(name))
	listen()
	if c, err := s.dial(); err == nil {
		c.Close()
		t.Fatal("accepted replacement after pinning")
	}
}

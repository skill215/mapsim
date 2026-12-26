// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: One-peer plan, descriptor and control admission tests.
// SPDX-AI-Date: 2026-12-25

//go:build linux && amd64

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func fixture(t *testing.T) endpoint {
	t.Helper()
	raw, err := os.ReadFile("../../examples/ipsp-hlr-cs.json")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.ReplaceAll(raw, []byte("127.0.0.1:2906"), []byte("10.97.0.1:2905"))
	raw = bytes.ReplaceAll(raw, []byte("127.0.0.1:0"), []byte("10.97.0.2:2905"))
	var ep endpoint
	if err = json.Unmarshal(raw, &ep); err != nil {
		t.Fatal(err)
	}
	return ep
}

func TestApprovalPinsBytes(t *testing.T) {
	ep := fixture(t)
	raw := encode(ep)
	profile := []byte(`{"nodes":[]}`)
	p, err := inspect(raw, profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range [][2][]byte{{append(bytes.Clone(raw), ' '), profile}, {raw, append(bytes.Clone(profile), ' ')}} {
		next, err := inspect(tc[0], tc[1])
		if err != nil || p.approval() == next.approval() {
			t.Fatal("input not bound", err)
		}
	}
	for _, bad := range [][]byte{nil, []byte(`{}`), []byte(`{"a":0,"A":0}`), []byte(`{"a":null}`), bytes.Repeat([]byte{' '}, 1<<20+1)} {
		if _, err := inspect(raw, bad); err == nil {
			t.Fatal("bad profile")
		}
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]any{
		"role": "sgp", "mode": "connect", "aspUp": "remote", "aspActive": "remote",
		"activationRC": 1, "dataProfile": "strict", "inboundData": map[string]int{"na": 8, "rc": 0},
		"outboundData": map[string]int{"na": 7, "rc": 0}, "setupTimeoutMs": 0, "bindings": []any{},
		"unexpected": 1, "local": "10.97.0.1:1", "remote": "10.97.0.1:2905",
	} {
		prev, ok := m[key]
		m[key] = value
		if _, err := inspect(encode(m), profile); err == nil {
			t.Error("accepted", key)
		}
		if ok {
			m[key] = prev
		} else {
			delete(m, key)
		}
	}
	for _, addr := range []string{"[::1]:2905", "127.0.0.1:2905", "0.0.0.0:2905", "10.97.0.2:0", "10.97.0.2:8411", "localhost:2905"} {
		m["remote"] = addr
		if _, err := inspect(encode(m), profile); err == nil {
			t.Errorf("accepted %q", addr)
		}
	}
}

func TestPeerCommands(t *testing.T) {
	obj := json.RawMessage(`{"value":1}`)
	for _, tc := range []struct {
		method, path, key, tag string
		body                   json.RawMessage
		ok                     bool
	}{
		{"GET", "links", "", "", nil, true}, {"GET", "capabilities", "", "", nil, true},
		{"GET", "events?after=ABC.12&limit=16", "", "", nil, true},
		{"GET", "operations/op-123", "", "", nil, true},
		{"PUT", "nodes/home/rules", "", `"rev-2"`, obj, true},
		{"POST", "preflight", "", "", obj, true}, {"POST", "commands/submit", "a", "b", obj, true},
		{"POST", "commands/resolve", "a", "", obj, true}, {"STOP", "", "", "", nil, true},
		{"GET", "events?limit=1&limit=2", "", "", nil, false},
		{"GET", "links/../capabilities", "", "", nil, false}, {"GET", "nodes/%2E/rules", "", "", nil, false},
		{"GET", "links", "", "", obj, false}, {"PUT", "nodes/home/rules", "", "", obj, false},
		{"POST", "commands/submit", "", "b", obj, false}, {"POST", "commands/submit", "a", "", obj, false},
		{"POST", "commands/submit", "a\r\nb", "b", obj, false}, {"POST", "commands/resolve", "", "", obj, false},
		{"POST", "commands/resolve", "  ", "", obj, false}, {"POST", "commands/submit", "a\x00", "b", obj, false},
		{"POST", "operations", "a", "", obj, false}, {"POST", "links/open", "", "", obj, false},
		{"STOP", "links", "", "", nil, false},
	} {
		cmd := command{"1", "session", "boot", tc.method, tc.path, tc.tag, tc.key, nil, tc.body}
		if _, err := parse(encode(cmd), "session", "boot"); (err == nil) != tc.ok {
			t.Errorf("%s %s: %v", tc.method, tc.path, err)
		}
	}
	raw := encode(command{ID: "1", Session: "session", Boot: "boot", Method: "GET", Path: "links"})
	for _, s := range [][]byte{bytes.ReplaceAll(raw, []byte("boot"), []byte("stale")), bytes.ReplaceAll(raw, []byte("session"), []byte("new")), append([]byte(`{"ID":"1",`), raw[1:]...), append([]byte(`{"bad":0,`), raw[1:]...), append(raw, []byte(strings.Repeat(" ", maxRequest))...)} {
		if _, err := parse(s, "session", "boot"); err == nil {
			t.Fatal("accepted malformed or stale command")
		}
	}
}

func TestPeerChannel(t *testing.T) {
	if checkChannel(0) == nil {
		t.Fatal("accepted stdin")
	}
	for _, kind := range []int{syscall.SOCK_STREAM, syscall.SOCK_DGRAM} {
		pair, err := syscall.Socketpair(syscall.AF_UNIX, kind, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, fd := range pair {
			defer syscall.Close(fd)
			if err := checkChannel(fd); (err == nil) != (kind == syscall.SOCK_STREAM) {
				t.Errorf("channel %d: %v", kind, err)
			}
		}
	}
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if checkChannel(fd) == nil {
		t.Fatal("unconnected socket")
	}
	addr := &syscall.SockaddrUnix{Name: filepath.Join(t.TempDir(), "stream")}
	if err := syscall.Bind(fd, addr); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 1); err != nil {
		t.Fatal(err)
	}
	client, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(client)
	if err := syscall.Connect(client, addr); err != nil {
		t.Fatal(err)
	}
	if checkChannel(client) == nil {
		t.Fatal("accepted named stream")
	}
}

func TestReopenPinnedGeneration(t *testing.T) {
	gen := uint64(1)
	q := command{ID: "r", Session: "s", Boot: "b", Method: "POST", Path: "links/lab-a/reopen", Generation: &gen, Body: json.RawMessage(`{}`)}
	if _, e := parse(encode(q), "s", "b"); e != nil {
		t.Fatal(e)
	}
	for _, edit := range []func(*command){
		func(c *command) { c.Generation = nil }, func(c *command) { c.Generation = new(uint64) },
		func(c *command) { c.Key = "retry" }, func(c *command) { c.Match = "tag" },
		func(c *command) { c.Body = json.RawMessage(`{"alias":"lab-a"}`) },
		func(c *command) { c.Path = "links/../reopen" }, func(c *command) { c.Path = "preflight" },
		func(c *command) { c.Method = "GET"; c.Path = "links"; c.Body = nil },
	} {
		copy := q
		edit(&copy)
		if _, e := parse(encode(copy), "s", "b"); e == nil {
			t.Error("accepted invalid reopen envelope")
		}
	}
	valid := `{"links":[{"alias":"lab-a","ready":false,"sigtran":{"generation":1,"retired":true,"reopenable":true}}]}`
	for _, tc := range []struct {
		raw    string
		status int
	}{
		{valid, 0}, {"{}", 503}, {strings.Replace(valid, "lab-a", "lab-b", 1), 404},
		{strings.Replace(valid, "1", "2", 1), 412}, {strings.Replace(valid, "false", "true", 1), 409},
		{strings.ReplaceAll(valid, "true", "false"), 409},
	} {
		if got := reopenStatus(q, []byte(tc.raw)); got != tc.status {
			t.Errorf("got %d want %d", got, tc.status)
		}
	}
}

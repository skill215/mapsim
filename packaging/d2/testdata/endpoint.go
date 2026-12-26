// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Fixed synthetic qualification endpoints, transport and inter-host checks.
// SPDX-AI-Date: 2026-12-25

//go:build linux && amd64 && d1init

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// A qualification peer with no network listeners or dialers. Its only data
// path is a caller-authenticated, ordered, private stdin/stdout session.
type object map[string]any

var kind, direction, nonce string
var seq int
var input = bufio.NewScanner(os.Stdin)

func check(ok bool, what string) {
	if !ok {
		panic(what)
	}
}
func must(e error) {
	if e != nil {
		panic(e)
	}
}
func peerInput() *bufio.Scanner { return input }
func param(key string) string {
	check(key == "mapsim.multi", "unknown parameter")
	if direction == "inbound" {
		return "52d639e735ad81042ecbdb9e5529ffc7e6207b8d5e1765cc6fa34c93968092da"
	}
	check(direction == "outbound", "invalid direction")
	return "61d249b305727cc37a230df7ca5aeeeca766b01a7adf313d59bf4d5928b8b770"
}
func info(state string, v object) {
	v["state"] = state
	v["nonce"] = nonce
	v["sequence"] = seq
	b, e := json.Marshal(v)
	must(e)
	_, e = os.Stdout.Write(append(b, '\n'))
	must(e)
}

type transport struct{ closed bool }

func step(request string) string {
	seq++
	check(seq <= 512, "step limit")
	info("exchange", object{"request": request})
	check(input.Scan(), "no receipt")
	value, ok := strings.CutPrefix(input.Text(), fmt.Sprintf("%d ", seq))
	check(ok, "stale reply")
	return value
}
func acknowledged(q string) { check(step(q) == "ok", "bad receipt") }
func openPeer() *transport  { acknowledged("open"); return &transport{} }
func (t *transport) close() {
	if !t.closed {
		t.closed = true
		acknowledged("close")
	}
}
func (t *transport) abort() { check(!t.closed, "closed"); t.closed = true; acknowledged("abort") }
func (t *transport) read() ([]byte, uint16) {
	check(!t.closed, "closed")
	stream, encoded, ok := strings.Cut(step("read"), " ")
	check(ok && (stream == "0" || stream == "1"), "bad stream")
	b, e := base64.StdEncoding.Strict().DecodeString(encoded)
	must(e)
	check(len(b) > 0 && len(b) <= 1200, "record length")
	return b, uint16(stream[0] - '0')
}
func (t *transport) write(stream uint16, b []byte) {
	check(!t.closed && stream <= 1 && len(b) > 0 && len(b) <= 1200, "invalid send")
	acknowledged(fmt.Sprintf("write %d %s", stream, base64.StdEncoding.EncodeToString(b)))
}
func fingerprint(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func main() {
	defer func() {
		if recover() != nil {
			fmt.Fprintln(os.Stderr, "qualification peer refused or disconnected")
			os.Exit(2)
		}
	}()
	check(os.Geteuid() != 0 && len(os.Args) == 1, "ordinary user required")
	time.AfterFunc(240*time.Second, func() { os.Exit(3) })
	input.Buffer(make([]byte, 2048), 2048)
	check(input.Scan(), "no challenge")
	fields := strings.Split(input.Text(), " ")
	check(len(fields) == 3 && fields[0] == "mapsim.pair.v1", "bad challenge")
	direction, nonce = fields[1], fields[2]
	check(kind == "duplex" && direction == "duplex" || kind == "multi" && (direction == "inbound" || direction == "outbound"), "unsupported case")
	_, e := hex.DecodeString(nonce)
	must(e)
	check(len(nonce) == 64, "challenge size")
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	must(e)
	check(len(boot) == 37, "boot identity")
	exe, e := os.ReadFile("/proc/self/exe")
	must(e)
	info("identified", object{"schema": "mapsim.pair.v1", "direction": direction, "executable": fingerprint(exe), "host": fingerprint(append([]byte(nonce), boot...))})
	check(input.Scan(), "missing decision")
	if input.Text() == "check "+nonce {
		info("verified", object{})
		return
	}
	check(input.Text() == "start "+nonce, "unapproved")
	peer()
	info("stopped", object{})
}

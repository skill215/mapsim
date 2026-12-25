// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Fail-closed identity, local API and bounded process helpers for offline delivery.
// SPDX-AI-Date: 2026-12-25

//go:build linux && amd64 && (d1memory || d1sigtran || d1init)

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var pin string
var base string
var metadata map[string]any

type object = map[string]any

func check(ok bool, why string) {
	if !ok {
		panic(errors.New(why))
	}
}
func must(err error) {
	if err != nil {
		panic(err)
	}
}
func read(file string) []byte { b, e := os.ReadFile(file); must(e); return b }
func digest(b []byte) string  { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func jsonBytes(v any) []byte  { b, e := json.Marshal(v); must(e); return b }
func decode(b []byte) object  { var v object; must(json.Unmarshal(b, &v)); return v }
func emit(v any)              { must(json.NewEncoder(os.Stdout).Encode(v)) }
func report(state string) object {
	o := object{"state": state, "ready": false, "instanceId": nil, "bootId": nil, "failure": nil, "cleanup": nil, "imageId": nil}
	for k, v := range metadata {
		o[k] = v
	}
	return o
}
func recoverMain() {
	if r := recover(); r != nil {
		o := report("failed")
		o["failure"] = fmt.Sprint(r)
		emit(o)
		os.Exit(1)
	}
}
func selfDir() string         { path, e := os.Executable(); must(e); return filepath.Dir(path) }
func file(name string) string { return filepath.Join(base, name) }
func verify(mode string, full bool) string {
	base = selfDir()
	b := read(file("assets.json"))
	check(pin != "" && digest(b) == pin, "asset manifest mismatch")
	doc := decode(b)
	metadata = doc["identity"].(object)
	check(metadata["mode"] == mode, "unexpected runtime")
	if mode == "sigtran" {
		metadata["guestManifest"] = pin
	}
	metadata["assetManifest"] = pin
	files := doc["files"].(object)
	for path, want := range files {
		if !full {
			break
		}
		st, e := os.Lstat(file(path))
		must(e)
		check(st.Mode().IsRegular() && digest(read(file(path))) == want, "integrity failure: "+path)
	}
	return doc["versionString"].(string)
}
func child(path string, args ...string) *exec.Cmd {
	c := exec.Command(path, args...)
	c.Env = []string{"PATH=/bin", "GOMAXPROCS=2", "HOME=/tmp", "LANG=C"}
	c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return c
}

var client = &http.Client{Timeout: 6 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}

func request(port, method, path string, body []byte, headers map[string]string) (int, http.Header, []byte, error) {
	req, e := http.NewRequest(method, "http://127.0.0.1:"+port+"/sim/v1/"+path, bytes.NewReader(body))
	if e != nil {
		return 0, nil, nil, e
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, e := client.Do(req)
	if e != nil {
		return 0, nil, nil, e
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	return resp.StatusCode, resp.Header, b, e
}
func call(port, method, path string, body []byte, key string) object {
	code, _, b, e := request(port, method, path, body, map[string]string{"Idempotency-Key": key})
	must(e)
	check(code >= 200 && code < 300, fmt.Sprintf("%s returned HTTP %d", path, code))
	return decode(b)
}
func capabilities(port, transport, id string, wait time.Duration) object {
	end := time.Now().Add(wait)
	for {
		code, _, b, err := request(port, "GET", "capabilities", nil, nil)
		if err == nil && code == 200 {
			c := decode(b)
			boot, _ := c["bootId"].(string)
			check(c["contract"] == "mapsim.ta.v1" && c["transport"] == transport && boot != "" && c["buildId"] == id, "runtime identity rejected")
			if c["ready"] == true {
				return c
			}
		}
		check(time.Now().Before(end), "readiness timeout")
		time.Sleep(60 * time.Millisecond)
	}
}
func lookup(port string, body []byte, key string) object {
	id := call(port, "POST", "operations", body, key)["id"].(string)
	end := time.Now().Add(6 * time.Second)
	for {
		op := call(port, "GET", "operations/"+id, nil, "")
		if op["state"] == "completed" {
			check(op["outcome"] == "result" && op["result"].(object)["servingNode"] == "msc-a", "unexpected SRI-SM outcome")
			return op
		}
		check(time.Now().Before(end), "SRI-SM timeout")
		time.Sleep(60 * time.Millisecond)
	}
}
func cli() string {
	if len(os.Args) == 1 {
		return "serve"
	}
	check(len(os.Args) == 2 && strings.TrimSpace(os.Args[1]) == os.Args[1], "invalid arguments")
	return os.Args[1]
}

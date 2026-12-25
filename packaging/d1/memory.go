// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Memory-only entry point, restricted loopback control and isolated smoke.
// SPDX-AI-Date: 2026-12-25

//go:build linux && amd64 && d1memory

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const port = "8080"

func executable() string { return file("mapsim") }
func id() string         { return metadata["buildId"].(string) }
func status() object {
	c := capabilities(port, "memory", id(), 0)
	o := report("ready")
	o["ready"] = true
	o["bootId"] = c["bootId"]
	o["instanceId"], _ = os.Hostname()
	o["profileDigest"] = c["profileDigest"]
	return o
}
func control() {
	status()
	b, e := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	must(e)
	check(len(b) < 1<<20, "request too large")
	var q struct {
		Method, Path, Key, IfMatch string
		Body                       json.RawMessage
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	must(decoder.Decode(&q))
	check(decoder.Decode(new(any)) == io.EOF, "one JSON object required")
	allowed := map[string]string{
		"GET":  `^(links|capabilities|operations/[A-Za-z0-9_.-]+|nodes/[A-Za-z0-9_-]+/rules|events(\?(after|limit)=[A-Za-z0-9_.-]+(&(after|limit)=[A-Za-z0-9_.-]+)?)?)$`,
		"PUT":  `^nodes/[A-Za-z0-9_-]+/rules$`,
		"POST": `^(preflight|commands/(submit|resolve)|operations|operations/[A-Za-z0-9_.-]+/cancel)$`,
	}
	pattern, ok := allowed[q.Method]
	check(ok && regexp.MustCompile(pattern).MatchString(q.Path) && !strings.Contains(q.Path, ".."), "unsupported request")
	headers := map[string]string{}
	if q.Key != "" {
		headers["Idempotency-Key"] = q.Key
	}
	if q.IfMatch != "" {
		headers["If-Match"] = q.IfMatch
	}
	code, h, data, e := request(port, q.Method, q.Path, q.Body, headers)
	must(e)
	emit(object{"http": code, "etag": h.Get("ETag"), "location": h.Get("Location"), "body": json.RawMessage(data)})
	if code < 200 || code >= 300 {
		os.Exit(2)
	}
}
func smoke() {
	cmd := child(executable())
	cmd.Stderr = os.Stderr
	must(cmd.Start())
	defer func() { cmd.Process.Signal(syscall.SIGTERM); must(cmd.Wait()) }()
	c := capabilities(port, "memory", id(), 5*time.Second)
	call(port, "PUT", "nodes/hlr-a/rules", read(file("hlr-rules.json")), "")
	op := lookup(port, read(file("sri-sm.json")), "smoke-01")
	o := report("memory-passed")
	o["bootId"] = c["bootId"]
	o["outcome"] = op["outcome"]
	o["instanceId"], _ = os.Hostname()
	emit(o)
}
func main() {
	defer recoverMain()
	action := cli()
	version := verify("memory", action != "health" && action != "status" && action != "api" && action != "rules")
	check(os.Geteuid() != 0, "non-root required")
	switch action {
	case "health", "status":
		emit(status())
	case "rules":
		status()
		emit(call(port, "PUT", "nodes/hlr-a/rules", read("/config/rules.json"), ""))
	case "api":
		control()
	case "verify", "--version", "serve", "profile", "smoke":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		data, e := exec.CommandContext(ctx, executable(), "--version").Output()
		must(e)
		check(strings.TrimSpace(string(data)) == version, "wrong executable version")
		if action == "--version" {
			fmt.Print(string(data))
			return
		}
		if action == "verify" {
			emit(report("verified"))
			return
		}
		if action == "smoke" {
			smoke()
			return
		}
		args := []string{executable(), "-listen", "127.0.0.1:" + port}
		if action == "profile" {
			args = append(args, "-profile", "/config/profile.json")
		}
		must(syscall.Exec(executable(), args, []string{"GOMAXPROCS=2"}))
	default:
		panic("unsupported Memory action")
	}
}

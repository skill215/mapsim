// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: D2 dedicated kernel PID 1 and bounded serial transport to the unmodified loopback API.
// SPDX-AI-Date: 2026-12-25

//go:build linux && amd64

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

func kernelParam(key string) string {
	var found string
	b, e := os.ReadFile("/proc/cmdline")
	must(e)
	for _, v := range strings.Fields(string(b)) {
		if value, ok := strings.CutPrefix(v, key+"="); ok {
			need(found == "" && value != "", "ambiguous boot parameters")
			found = value
		}
	}
	need(found != "", "missing boot parameter")
	return found
}
func busy(args ...string) string {
	c := exec.Command("/busybox", args...)
	c.Stdin = os.Stdin
	b, e := c.Output()
	need(e == nil, "Guest setup failed: "+args[0])
	return strings.TrimSpace(string(b))
}
func publish(session string, r record) {
	r["session"] = session
	r["schema"] = schema
	_, e := fmt.Println("D2", string(encode(r)))
	must(e)
}
func guestMain() {
	if os.Geteuid() != 0 {
		os.Exit(2)
	}
	if _, e := os.Lstat("/proc/cmdline"); !os.IsNotExist(e) {
		os.Exit(2)
	}
	session := ""
	defer func() {
		if r := recover(); r != nil {
			publish(session, record{"state": "failed", "failure": fmt.Sprint(r)})
		}
		syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
		os.Exit(1)
	}()
	for _, pair := range [][2]string{{"proc", "/proc"}, {"sysfs", "/sys"}, {"devtmpfs", "/dev"}} {
		must(syscall.Mount(pair[0], pair[1], pair[0], 0, ""))
	}
	session = kernelParam("mapsim.session")
	need(kernelParam("mapsim.sctp_lab") == "1" && busy("uname", "-r") == kernel, "wrong boot identity")
	p, e := inspect(file("/endpoint.json", 64<<10), file("/profile.json", 1<<20))
	must(e)
	if mac := kernelParam("mapsim.peer_mac"); mac != "none" {
		p.Channel, e = external(mac)
		must(e)
	}
	need(kernelParam("mapsim.ipsp_sha256") == p.Endpoint && kernelParam("mapsim.approval") == p.approval(), "unapproved Guest inputs")
	need(digest(file("/mapsim-guest", 32<<20)) == executableID, "wrong Guest executable")
	busy("stty", "raw", "-echo")
	busy("ip", "link", "set", "lo", "up")
	for _, name := range []string{"udp_tunnel.ko", "ip6_udp_tunnel.ko", "sctp.ko", "e1000.ko"} {
		busy("insmod", "/"+name)
	}
	_, e = os.Stat("/proc/net/sctp/assocs")
	must(e)
	busy("ip", "addr", "add", p.Local.Addr().String()+"/32", "dev", "eth0")
	busy("ip", "link", "set", "eth0", "up")
	busy("ip", "route", "add", p.Remote.Addr().String()+"/32", "dev", "eth0")
	ifaces, e := net.Interfaces()
	must(e)
	need(len(ifaces) == 2, "unexpected interface")
	// The formal binary independently checks the exact tuple, route, boot
	// marker and endpoint digest before it will open an SCTP socket.
	c := exec.Command("/mapsim-guest", "-listen", "127.0.0.1:18081", "-profile", "/profile.json", "-isolated-sctp", "-sigtran", "/endpoint.json")
	c.Env = []string{"GOMAXPROCS=2"}
	must(c.Start())
	exited := make(chan struct{})
	var status error
	go func() { status = c.Wait(); close(exited) }()
	var boot string
	func() {
		defer func() {
			c.Process.Signal(syscall.SIGTERM)
			select {
			case <-exited:
			case <-time.After(8 * time.Second):
				c.Process.Kill()
				<-exited
				panic("simulator drain timeout")
			}
		}()
		boot = serve(session, p, exited)
	}()
	need(status == nil, "simulator failed")
	publish(session, record{"state": "drained", "bootId": boot})
}

var client = &http.Client{
	Timeout:       8 * time.Second,
	Transport:     &http.Transport{DisableKeepAlives: true, Proxy: nil},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func exchange(c command) (int, http.Header, []byte, error) {
	req, err := http.NewRequest(c.Method, "http://127.0.0.1:18081/sim/v1/"+c.Path, bytes.NewReader(c.Body))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Key != "" {
		req.Header.Set("Idempotency-Key", c.Key)
	}
	if c.Match != "" {
		req.Header.Set("If-Match", c.Match)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	need(len(b) <= maxResponse && json.Valid(b), "invalid control response")
	return resp.StatusCode, resp.Header, b, err
}

// PID 1 is the only control client. It issues exactly one request at a
// time. A retired link cannot advance until the explicit POST below.
func reopenStatus(c command, data []byte) int {
	var view struct {
		Links []struct {
			Alias   string
			Ready   bool
			SIGTRAN *struct {
				Generation          uint64
				Retired, Reopenable bool
			}
		}
	}
	if json.Unmarshal(data, &view) != nil || len(view.Links) != 1 || view.Links[0].SIGTRAN == nil {
		return 503
	}
	link := view.Links[0]
	if c.Path != "links/"+link.Alias+"/reopen" {
		return 404
	}
	if c.Generation == nil || link.SIGTRAN.Generation != *c.Generation {
		return 412
	}
	if link.Ready || !link.SIGTRAN.Retired || !link.SIGTRAN.Reopenable {
		return 409
	}
	return 0
}

func dispatch(c command) (int, http.Header, []byte, error) {
	if c.Generation != nil {
		code, h, data, err := exchange(command{Method: "GET", Path: "links"})
		if err != nil || code != 200 {
			return code, h, data, err
		}
		if status := reopenStatus(c, data); status != 0 {
			return status, nil, encode(record{"code": "reopen_precondition", "message": "Link identity or retirement state does not allow reopen"}), nil
		}
	}
	return exchange(c)
}
func serve(session string, p plan, exited <-chan struct{}) string {
	deadline := time.Now().Add(15 * time.Second)
	for {
		select {
		case <-exited:
			panic("simulator startup refused")
		default:
		}
		status, _, b, err := exchange(command{Method: "GET", Path: "links"})
		if err == nil && status == 200 {
			var r struct {
				Links []struct{ SIGTRAN struct{ Bound bool } }
			}
			must(json.Unmarshal(b, &r))
			if len(r.Links) == 1 && r.Links[0].SIGTRAN.Bound {
				break
			}
		}
		need(time.Now().Before(deadline), "bind deadline")
		time.Sleep(50 * time.Millisecond)
	}
	code, _, b, e := exchange(command{Method: "GET", Path: "capabilities"})
	need(e == nil && code == 200, "capabilities unavailable")
	var caps record
	must(json.Unmarshal(b, &caps))
	boot, ok := caps["bootId"].(string)
	need(ok && boot != "" && caps["buildId"] == p.Build && caps["endpointDigest"] == p.Endpoint && caps["profileDigest"] == p.Profile && caps["contract"] == contract && caps["transport"] == "sigtran", "capabilities mismatch")
	kernelBoot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	must(e)
	publish(session, record{"state": "bound", "kernelBootId": strings.TrimSpace(string(kernelBoot)), "approval": p.approval(), "bootId": boot, "buildId": p.Build, "contract": contract, "ready": caps["ready"]})
	frames := make(chan []byte)
	go func() {
		defer close(frames)
		s := bufio.NewScanner(os.Stdin)
		s.Buffer(nil, maxRequest+1)
		for s.Scan() {
			frames <- bytes.Clone(s.Bytes())
		}
	}()
	for {
		var raw []byte
		select {
		case <-exited:
			panic("simulator exited")
		case raw = <-frames:
			need(raw != nil, "serial disconnected")
		}
		c, e := parse(raw, session, boot)
		must(e)
		if c.Method == "STOP" {
			return boot
		}
		code, header, data, err := dispatch(c)
		need(err == nil, "control transport failed")
		publish(session, record{"state": "response", "id": c.ID, "bootId": boot, "http": code, "etag": header.Get("ETag"), "location": header.Get("Location"), "body": json.RawMessage(data)})
	}
}

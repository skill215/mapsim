// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Dedicated initramfs PID 1, pinned synthetic endpoints and bounded loopback acceptance.
// SPDX-AI-Date: 2026-12-25

//go:build linux && amd64 && d1init

package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"
)

var nonce, boot, role, appID string

func info(state string, extra object) {
	extra["nonce"] = nonce
	extra["kernelBootId"] = boot
	extra["state"] = state
	extra["role"] = role
	extra["buildId"] = appID
	fmt.Println("D1", string(jsonBytes(extra)))
}
func run(args ...string) string {
	c := child("/busybox", args...)
	c.Stderr = os.Stderr
	b, e := c.Output()
	must(e)
	return strings.TrimSpace(string(b))
}
func param(key string) string {
	found := ""
	for _, v := range strings.Fields(string(read("/proc/cmdline"))) {
		if strings.HasPrefix(v, key+"=") {
			check(found == "", "duplicate kernel parameter")
			found = strings.TrimPrefix(v, key+"=")
		}
	}
	check(found != "", "missing kernel parameter "+key)
	return found
}
func waitForBound(port string) {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		code, _, b, e := request(port, "GET", "links", nil, nil)
		if e == nil && code == 200 {
			link := decode(b)["links"].([]any)[0].(object)
			if state, ok := link["sigtran"].(object); ok && state["bound"] == true {
				return
			}
		}
		time.Sleep(60 * time.Millisecond)
	}
	panic("listener not bound")
}
func app(port, endpoint string) *exec.Cmd {
	c := child("/mapsim-guest", "-listen", "127.0.0.1:"+port, "-isolated-sctp", "-sigtran", "/"+endpoint+".json")
	c.Stderr = os.Stderr
	must(c.Start())
	return c
}
func stop(c *exec.Cmd) { must(c.Process.Signal(syscall.SIGTERM)); must(c.Wait()) }
func service() {
	if role == "peer" {
		peer()
		return
	}
	path, node := "sigtran-hlr", "hlr-a"
	if role == "listener" {
		path, node = "pair", "home"
	}
	h := app("18081", path)
	defer stop(h)
	waitForBound("18081")
	call("18081", "PUT", "nodes/"+node+"/rules", read("/hlr-rules.json"), "")
	if role == "listener" {
		info("bound", object{})
		c := capabilities("18081", "sigtran", appID, 35*time.Second)
		info("ready", object{"bootId": c["bootId"]})
	} else {
		g := app("18080", "sigtran-gmsc")
		defer stop(g)
		hcap := capabilities("18081", "sigtran", appID, 20*time.Second)
		c := capabilities("18080", "sigtran", appID, 10*time.Second)
		check(c["bootId"] != hcap["bootId"], "repeated boot")
		info("ready", object{"bootId": c["bootId"], "hlrBootId": hcap["bootId"]})
		start := time.Now()
		result := lookup("18080", read("/sri-sm.json"), "isolated-01")
		info("passed", object{"bootId": c["bootId"], "outcome": result["outcome"], "latencyMs": time.Since(start).Milliseconds()})
	}
	input := bufio.NewScanner(os.Stdin)
	for input.Scan() {
		switch strings.TrimSpace(input.Text()) {
		case "stop":
			return
		case "check":
			c := capabilities("18081", "sigtran", appID, 0)
			if role == "loop" {
				c = capabilities("18080", "sigtran", appID, 0)
			}
			info("alive", object{"bootId": c["bootId"]})
		}
	}
	panic("serial channel closed")
}
func setup() {
	for _, fs := range []string{"proc", "sysfs", "devtmpfs"} {
		must(syscall.Mount(fs, map[string]string{"proc": "/proc", "sysfs": "/sys", "devtmpfs": "/dev"}[fs], fs, 0, ""))
	}
	nonce = param("mapsim.nonce")
	role = param("mapsim.role")
	check(param("mapsim.sctp_lab") == "1" && slices.Contains([]string{"loop", "listener", "peer"}, role), "unexpected boot")
	boot = strings.TrimSpace(string(read("/proc/sys/kernel/random/boot_id")))
	check(len(boot) == 36 && run("uname", "-r") == param("mapsim.kernel"), "guest identity mismatch")
	b := read("/manifest")
	check(digest(b) == pin, "core digest")
	m := decode(b)
	for name, hash := range m["files"].(object) {
		check(digest(read("/"+name)) == hash, "wrong "+name)
	}
	appID = digest(read("/mapsim-guest"))
	ver, e := child("/mapsim-guest", "--version").Output()
	must(e)
	check(strings.TrimSpace(string(ver)) == m["version"], "incorrect binary")
	check(run("ls", "/sys/class/net") == "lo" || role != "loop", "unexpected network")
	run("ip", "link", "set", "lo", "up")
	for _, name := range strings.Fields(string(read("/modules"))) {
		check(!strings.Contains(name, "/") && strings.HasSuffix(name, ".ko"), "invalid module")
		run("insmod", "/"+name)
	}
	_, e = os.Stat("/proc/net/sctp/assocs")
	must(e)
	if role != "loop" {
		check(param("mapsim.ipsp_sha256") == digest(read("/pair.json")), "pair digest")
		local, remote := "10.97.0.1", "10.97.0.2"
		if role == "peer" {
			local, remote = remote, local
		}
		run("ip", "addr", "add", local+"/32", "dev", "eth0")
		run("ip", "link", "set", "eth0", "up")
		run("ip", "route", "add", remote+"/32", "dev", "eth0")
		ifaces, e := net.Interfaces()
		must(e)
		check(len(ifaces) == 2, "unexpected network")
		eth, e := net.InterfaceByName("eth0")
		must(e)
		addresses, e := eth.Addrs()
		must(e)
		check(len(addresses) == 1 && addresses[0].String() == local+"/32" && len(strings.Split(strings.TrimSpace(string(read("/proc/net/route"))), "\n")) == 2, "unexpected peer network")
	}
	info("booted", object{"kernel": run("uname", "-r")})
}
func main() {
	if os.Getpid() != 1 || os.Geteuid() != 0 || os.Args[0] != "/init" {
		os.Exit(2)
	}
	if _, e := os.Stat("/proc/cmdline"); !os.IsNotExist(e) {
		os.Exit(2)
	}
	defer func() {
		if r := recover(); r != nil {
			info("failed", object{"reason": fmt.Sprint(r)})
		}
		syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
		os.Exit(1)
	}()
	setup()
	service()
	info("stopped", object{})
}

// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Non-root TCG supervisor with local instance locks, serial evidence and bounded cleanup.
// SPDX-AI-Date: 2026-12-26

//go:build linux && amd64 && d1sigtran

package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
)

var instance, controlDir, endpoint, rt string
var rtDoc object

func identify() {
	instance = os.Getenv("MAPSIM_INSTANCE")
	if instance == "" {
		instance = "default"
	}
	check(regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$").MatchString(instance), "invalid instance")
	controlDir = fmt.Sprintf("/tmp/mapsim-%d-%s", os.Getuid(), instance)
	endpoint = controlDir + "/state.sock"
	metadata["instanceId"] = instance
}
func owned() {
	st, e := os.Lstat(controlDir)
	must(e)
	check(st.IsDir() && st.Mode().Perm() == 0700 && int(st.Sys().(*syscall.Stat_t).Uid) == os.Getuid(), "foreign instance")
}
func lock(create bool) *os.File {
	if create {
		if e := os.Mkdir(controlDir, 0700); e != nil && !os.IsExist(e) {
			must(e)
		}
	}
	owned()
	f, e := os.Open(controlDir)
	must(e)
	must(syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
	if st, e := os.Lstat(endpoint); e == nil {
		check(st.Mode()&os.ModeSocket != 0, "unexpected state entry")
		must(os.Remove(endpoint))
	} else {
		check(os.IsNotExist(e), "cannot check instance")
	}
	return f
}
func query(action string) {
	owned()
	c, e := net.DialTimeout("unix", endpoint, 2*time.Second)
	must(e)
	defer c.Close()
	must(c.SetDeadline(time.Now().Add(3 * time.Second)))
	_, e = fmt.Fprintln(c, action)
	must(e)
	r, e := io.ReadAll(io.LimitReader(c, 65536))
	must(e)
	data := decode(r)
	check(data["instanceId"] == instance && data["assetManifest"] == pin, "unexpected instance")
	emit(data)
	if action == "health" && data["ready"] != true {
		os.Exit(1)
	}
}
func material() {
	rt = file("runtime")
	wanted, _ := metadata["runtimeManifest"].(string)
	check(regexp.MustCompile("^[a-f0-9]{64}$").MatchString(wanted), "missing runtime pin")
	if supplied := os.Getenv("MAPSIM_RUNTIME_SHA256"); supplied != "" {
		check(supplied == wanted, "wrong runtime approval")
	}
	if _, e := os.Stat(rt + "/runtime.json"); e != nil {
		panic("mount approved runtime directory at /opt/mapsim/runtime or install alongside control")
	}
	raw := read(rt + "/runtime.json")
	check(digest(raw) == wanted, "runtime manifest mismatch")
	rtDoc = decode(raw)
	check(rtDoc["schema"] == "mapsim.tcg.v1" && rtDoc["kernel"] == metadata["kernel"] && rtDoc["sources"] == metadata["sources"], "wrong kernel or dependency set")
	files := rtDoc["files"].(object)
	for _, name := range []string{"kernel", "drivers.cpio", "qemu", "bios", "lib/ld-linux-x86-64.so.2", "firmware/linuxboot_dma.bin"} {
		check(files[name] != nil, "missing "+name)
	}
	count := 0
	must(filepath.WalkDir(rt, func(path string, d os.DirEntry, e error) error {
		must(e)
		if d.IsDir() {
			return nil
		}
		name, e := filepath.Rel(rt, path)
		must(e)
		check(d.Type().IsRegular(), "invalid runtime type")
		if name != "runtime.json" {
			check(digest(read(path)) == files[name], "runtime integrity failure "+name)
			count++
		}
		return nil
	}))
	check(count == len(files), "runtime incomplete")
	metadata["runtimeManifest"] = wanted
}
func serialRequest(v *machine, s string) { _, e := fmt.Fprintln(v.in, s); must(e) }

type machine struct {
	role, boot, app                        string
	cmd                                    *exec.Cmd
	in                                     io.WriteCloser
	exited                                 chan error
	waited, stopped, booted, ready, passed bool
	last                                   time.Time
}
type event struct {
	vm   *machine
	line string
	err  error
	done bool
}

func launch(v *machine, events chan<- event, nonce string, link *os.File) {
	initrd, e := os.CreateTemp("/tmp", "d1-")
	must(e)
	defer initrd.Close()
	must(os.Remove(initrd.Name()))
	for _, name := range []string{file("core.cpio"), rt + "/drivers.cpio"} {
		_, e = initrd.Write(read(name))
		must(e)
	}
	_, e = initrd.Seek(0, 0)
	must(e)
	appendLine := "console=ttyS0 loglevel=3 panic=-1 random.trust_cpu=on ipv6.disable=1 mapsim.sctp_lab=1 mapsim.kernel=" + metadata["kernel"].(string) + " mapsim.role=" + v.role + " mapsim.nonce=" + nonce
	args := []string{"--inhibit-cache", "--library-path", rt + "/lib", rt + "/qemu", "-L", rt + "/firmware", "-bios", rt + "/bios", "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-smp", "2", "-m", "1024", "-no-reboot", "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "stdio", "-kernel", rt + "/kernel", "-initrd", "/proc/self/fd/3"}
	fds := []*os.File{initrd}
	if link == nil {
		args = append(args, "-nic", "none")
	} else {
		appendLine += " mapsim.ipsp_sha256=" + metadata["endpointDigest"].(string)
		mac := "52:54:00:00:01:01"
		if v.role == "peer" {
			mac = "52:54:00:00:01:02"
		}
		args = append(args, "-netdev", "socket,id=pair,fd=4", "-device", "e1000,netdev=pair,romfile=,mac="+mac)
		fds = append(fds, link)
	}
	c := child(rt+"/lib/ld-linux-x86-64.so.2", append(args, "-append", appendLine)...)
	c.Dir = rt
	c.ExtraFiles = fds
	c.Stderr = os.Stderr
	v.in, e = c.StdinPipe()
	must(e)
	out, e := c.StdoutPipe()
	must(e)
	must(c.Start())
	v.cmd = c
	v.exited = make(chan error, 1)
	go func() {
		s := bufio.NewScanner(out)
		for s.Scan() {
			line := s.Text()
			if strings.HasPrefix(line, "D1 ") {
				select {
				case events <- event{vm: v, line: line[3:]}:
				default:
					c.Process.Kill()
				}
			} else {
				fmt.Fprintln(os.Stderr, line)
			}
		}
		if s.Err() != nil {
			c.Process.Kill()
		}
		err := c.Wait()
		v.exited <- err
		events <- event{vm: v, err: err, done: true}
	}()
}
func reap(v *machine) {
	if v.cmd == nil || v.waited {
		return
	}
	v.cmd.Process.Kill()
	<-v.exited
}
func run(mode string) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	l := lock(true)
	defer l.Close()
	ln, e := net.ListenUnix("unix", &net.UnixAddr{Name: endpoint, Net: "unix"})
	must(e)
	defer ln.Close()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
	defer signal.Stop(sig)
	timeout := 5 * time.Minute
	if t := os.Getenv("MAPSIM_TIMEOUT"); t != "" {
		timeout, e = time.ParseDuration(t)
		must(e)
		check(timeout >= time.Second && timeout <= 24*time.Hour, "invalid timeout")
	}
	material()
	b := make([]byte, 16)
	_, e = rand.Read(b)
	must(e)
	nonce := hex.EncodeToString(b)
	metadata["runId"] = nonce
	state := report("starting")
	emit(state)
	requests := make(chan *net.UnixConn)
	go func() {
		for {
			c, e := ln.AcceptUnix()
			if e != nil {
				return
			}
			requests <- c
		}
	}()
	events := make(chan event, 32)
	a := &machine{role: "loop"}
	vms := []*machine{a}
	var link [2]*os.File
	if mode == "pair" {
		a.role = "listener"
		vms = append(vms, &machine{role: "peer"})
		fd, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
		must(e)
		for i := range link {
			link[i] = os.NewFile(uintptr(fd[i]), "pair")
			defer link[i].Close()
		}
	}
	defer func() { metadata["cleanup"] = "reaped" }()
	for i, v := range vms {
		defer reap(v)
		launch(v, events, nonce, link[i])
		if link[i] != nil {
			link[i].Close()
		}
	}
	start := time.Now()
	bound, begun, stopping := false, false, false
	end := time.NewTimer(timeout)
	defer end.Stop()
	stopBy := time.NewTimer(90 * time.Second)
	defer stopBy.Stop()
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	stopAll := func() {
		if stopping {
			return
		}
		stopping = true
		state["ready"] = false
		state["state"] = "stopping"
		stopBy.Reset(12 * time.Second)
		for _, v := range vms {
			if !v.waited {
				serialRequest(v, "stop")
			}
		}
	}
	for {
		select {
		case <-end.C:
			panic("runtime timeout")
		case <-stopBy.C:
			panic("boot or stop timeout")
		case <-sig:
			stopAll()
		case c := <-requests:
			c.SetDeadline(time.Now().Add(time.Second))
			line, _ := bufio.NewReader(c).ReadString('\n')
			if line == "stop\n" {
				stopAll()
			}
			c.Write(jsonBytes(state))
			c.Close()
		case <-tick.C:
			if !stopping && mode == "serve" && a.passed {
				check(time.Since(a.last) < 12*time.Second, "heartbeat lost")
				serialRequest(a, "check")
			}
		case ev := <-events:
			v := ev.vm
			if ev.done {
				v.waited = true
				must(ev.err)
				check(stopping && v.stopped, "guest exited unexpectedly")
				done := true
				for _, x := range vms {
					done = done && x.waited
				}
				if done {
					state["state"] = "stopped"
					state["cleanup"] = "reaped"
					state["ready"] = false
					emit(state)
					return
				}
				continue
			}
			msg := decode([]byte(ev.line))
			check(msg["nonce"] == nonce && msg["role"] == v.role && msg["buildId"] == metadata["buildId"], "serial identity mismatch")
			boot := msg["kernelBootId"].(string)
			check(boot != "" && (v.boot == "" || v.boot == boot), "boot changed")
			v.boot = boot
			switch msg["state"] {
			case "booted":
				check(!v.booted && msg["kernel"] == metadata["kernel"], "guest kernel mismatch")
				v.booted = true
				state[v.role+"KernelBootId"] = boot
				state["state"] = "booted"
				emit(state)
			case "bound":
				check(v == a && v.booted, "invalid binding")
				bound = true
			case "ready":
				check(v.booted && v == a, "out of order")
				v.ready = true
				v.app = msg["bootId"].(string)
				check(v.app != "", "missing boot ID")
				state["bootId"] = v.app
				state["state"] = "sigtran-ready"
				state["ready"] = false
				state["startupMs"] = time.Since(start).Milliseconds()
				emit(state)
			case "alive":
				check(v.ready && msg["bootId"] == v.app, "heartbeat identity")
				v.last = time.Now()
			case "passed":
				check(v.booted && msg["outcome"] == "result" && ((mode == "pair" && v.role == "peer" && begun) || (mode != "pair" && msg["bootId"] == a.app)), "outcome rejected")
				v.passed = true
				v.last = time.Now()
				state["latencyMs"] = msg["latencyMs"]
			case "stopped":
				check(stopping, "unexpected shutdown")
				v.stopped = true
			default:
				panic(fmt.Sprint("guest failure ", msg["reason"]))
			}
			if bound && !begun && mode == "pair" && vms[1].booted {
				check(vms[1].boot != a.boot, "reused guest")
				begun = true
				serialRequest(vms[1], "begin")
			}
			if !stopping && a.ready && vms[len(vms)-1].passed && state["outcome"] == nil {
				state["outcome"] = "result"
				state["ready"] = true
				state["state"] = "passed"
				emit(state)
				stopBy.Stop()
				if mode != "serve" {
					stopAll()
				}
			}
		}
	}
}
func main() {
	defer recoverMain()
	action := cli()
	version := verify("sigtran", action != "status" && action != "health" && action != "stop")
	check(os.Geteuid() != 0, "non-root required")
	identify()
	switch action {
	case "--version":
		fmt.Println(version)
	case "peer-kit":
		_, e := os.Stdout.Write(read(file("peer-kit.tar")))
		must(e)
	case "runtime-kit":
		_, e := os.Stdout.Write(read(file("runtime-kit.tar")))
		must(e)
	case "verify":
		emit(report("core-verified"))
	case "preflight":
		material()
		emit(report("verified"))
	case "health", "status", "stop":
		query(action)
	case "create", "cleanup":
		f := lock(action == "create")
		defer f.Close()
		if action == "create" {
			emit(report("created"))
			return
		}
		must(os.Remove(controlDir))
		o := report("removed")
		o["cleanup"] = "removed"
		emit(o)
	case "serve", "smoke", "pair":
		run(action)
	default:
		panic("unsupported Guest action")
	}
}

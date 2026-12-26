// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: D2 Linux host adapter for one inherited or explicitly opened private QEMU Ethernet channel.
// SPDX-AI-Date: 2026-12-26

//go:build linux && amd64

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

type record map[string]any

func emit(v any) { must(json.NewEncoder(os.Stdout).Encode(v)) }
func newID() string {
	b := make([]byte, 16)
	_, e := rand.Read(b)
	must(e)
	return hex.EncodeToString(b)
}
func checkChannel(fd int) error {
	if fd < 3 {
		return fmt.Errorf("missing transport descriptor")
	}
	k, e := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	// Linux returns only sa_family for an unnamed socketpair. SockaddrUnix.Name
	// alone cannot distinguish it from a named abstract socket with an empty name.
	if e != nil || k != syscall.SOCK_STREAM {
		return fmt.Errorf("expected stream descriptor")
	}
	for _, op := range []uintptr{syscall.SYS_GETSOCKNAME, syscall.SYS_GETPEERNAME} {
		var addr syscall.RawSockaddrUnix
		size := uint32(unsafe.Sizeof(addr))
		_, _, errno := syscall.Syscall(op, uintptr(fd), uintptr(unsafe.Pointer(&addr)), uintptr(unsafe.Pointer(&size)))
		if errno != 0 || addr.Family != syscall.AF_UNIX || size != uint32(unsafe.Sizeof(addr.Family)) {
			return fmt.Errorf("expected an inherited connected anonymous Unix stream")
		}
	}
	return nil
}

// Add a separate initramfs segment, leaving the sealed distribution intact.
func overlay(init, ep, profile []byte) []byte {
	var b bytes.Buffer
	pad := func(n int) {
		for b.Len()%n != 0 {
			b.WriteByte(0)
		}
	}
	add := func(i, mode int, path string, data []byte) {
		b.WriteString("070701")
		for _, v := range []int{i, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(path) + 1, 0} {
			fmt.Fprintf(&b, "%08x", v)
		}
		b.WriteString(path)
		b.WriteByte(0)
		pad(4)
		b.Write(data)
		pad(4)
	}
	add(1, 0100755, "peer-init", init)
	add(2, 0100400, "endpoint.json", ep)
	add(3, 0100400, "profile.json", profile)
	add(0, 0, "TRAILER!!!", nil)
	pad(512)
	return b.Bytes()
}

// Only the SIGTRAN image sets this at link time. It binds the in-image
// supervisor. Native qualification still requires the original Guest pin.
var imageSupervisor string

func imageDispatch(args []string, dir string) []string {
	if len(args) < 2 || args[1] != "peer" {
		return nil
	}
	need(len(args) >= 3 && (args[2] == "plan" || args[2] == "attach"), "expected peer plan or peer attach")
	out := append([]string{args[0]}, args[2:]...)
	if args[2] == "attach" {
		out = append(out, "--guest", dir)
	}
	return out
}

func preflight(dir string) {
	path := filepath.Join(dir, "control")
	expected := controllerID
	if imageSupervisor != "" {
		expected = imageSupervisor
	}
	need(digest(file(path, 8<<20)) == expected, "untrusted controller")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, path, "preflight")
	c.Env = []string{"GOMAXPROCS=2", "LANG=C"}
	if supplied := os.Getenv("MAPSIM_RUNTIME_SHA256"); supplied != "" {
		need(supplied == runtimeID, "wrong runtime approval")
		c.Env = append(c.Env, "MAPSIM_RUNTIME_SHA256="+supplied)
	}
	b, e := c.Output()
	var info record
	need(e == nil && json.Unmarshal(b, &info) == nil && info["state"] == "verified" && info["runtimeManifest"] == runtimeID && info["buildId"] == executableID, "Guest runtime verification failed")
}

type adapter struct {
	dir, channelDir string
	p               plan
	raw, profile    []byte
	session         string
	fd              int
	lifetime        time.Duration
}

func staticBuild() bool {
	info, ok := debug.ReadBuildInfo()
	if ok {
		for _, v := range info.Settings {
			if v.Key == "CGO_ENABLED" {
				return v.Value == "0"
			}
		}
	}
	return false
}
func (a adapter) launch() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var link *os.File
	var gate *channel
	mac := "none"
	if a.p.Channel != nil {
		mac = a.p.Channel.Peer
		gate, link = newChannel(a.p, a.channelDir)
		defer gate.close()
	} else {
		link = os.NewFile(uintptr(a.fd), "peer")
	}
	defer link.Close()
	rt := filepath.Join(a.dir, "runtime")
	core := file(filepath.Join(a.dir, "core.cpio"), 40<<20)
	need(digest(core) == coreID, "unexpected Guest core")
	f, e := os.CreateTemp("", "mapsim-peer-*")
	must(e)
	defer f.Close()
	must(os.Remove(f.Name()))
	init, e := os.ReadFile("/proc/self/exe")
	must(e)
	for _, data := range [][]byte{core, file(rt+"/drivers.cpio", 16<<20), overlay(init, a.raw, a.profile)} {
		_, e = f.Write(data)
		must(e)
	}
	_, e = f.Seek(0, 0)
	must(e)
	args := "console=ttyS0,115200 loglevel=2 panic=-1 random.trust_cpu=on ipv6.disable=1 rdinit=/peer-init mapsim.sctp_lab=1 mapsim.ipsp_sha256=" + a.p.Endpoint + " mapsim.approval=" + a.p.approval() + " mapsim.session=" + a.session + " mapsim.peer_mac=" + mac
	c := exec.Command(rt+"/lib/ld-linux-x86-64.so.2", "--inhibit-cache", "--library-path", rt+"/lib", rt+"/qemu",
		"-L", rt+"/firmware", "-bios", rt+"/bios", "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-smp", "2", "-m", "1024",
		"-no-reboot", "-nodefaults", "-monitor", "none", "-display", "none", "-serial", "stdio", "-kernel", rt+"/kernel",
		"-initrd", "/proc/self/fd/3", "-netdev", "socket,id=one,fd=4", "-device", "e1000,netdev=one,romfile=,mac=52:54:00:00:01:01", "-append", args)
	c.ExtraFiles = []*os.File{f, link}
	c.Env = []string{"LANG=C", "HOME=/tmp"}
	c.Dir = rt
	c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	in, e := c.StdinPipe()
	must(e)
	out, e := c.StdoutPipe()
	must(e)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	defer signal.Stop(stop)
	must(c.Start())
	link.Close()
	waited := false
	defer func() {
		if !waited {
			c.Process.Kill()
			c.Wait()
		}
	}()
	lines := make(chan record)
	go func() {
		defer close(lines)
		s := bufio.NewScanner(out)
		s.Buffer(nil, 2*maxResponse)
		for s.Scan() {
			text, found := strings.CutPrefix(s.Text(), "D2 ")
			if !found {
				continue
			}
			var v record
			d := json.NewDecoder(strings.NewReader(text))
			d.UseNumber()
			if !json.Valid([]byte(text)) || d.Decode(&v) != nil {
				return
			}
			lines <- v
		}
	}()
	requests := make(chan []byte)
	go func() {
		defer close(requests)
		scan := bufio.NewScanner(os.Stdin)
		scan.Buffer(nil, maxRequest+1)
		for scan.Scan() {
			requests <- bytes.Clone(scan.Bytes())
		}
		if scan.Err() != nil {
			requests <- nil
		}
	}()
	boot := ""
	pending := ""
	timer := time.NewTimer(60 * time.Second)
	defer timer.Stop()
	limit := time.NewTimer(a.lifetime)
	defer limit.Stop()
	var input <-chan []byte
	ending, stopped := false, false
	// Keep the deadline and signals live even if the guest stops reading.
	writes := make(chan []byte, 2)
	writeErr := make(chan error, 1)
	go func() {
		for raw := range writes {
			if _, err := in.Write(append(raw, '\n')); err != nil {
				writeErr <- err
				return
			}
		}
	}()
	defer close(writes)
	send := func(raw []byte) { writes <- raw }
	finish := func() {
		if ending {
			return
		}
		input = nil
		ending = true
		timer.Reset(15 * time.Second)
		send(encode(command{Session: a.session, Boot: boot, Method: "STOP", ID: "shutdown"}))
	}
	for {
		select {
		case err := <-writeErr:
			must(err)
		case <-limit.C:
			panic("session deadline")
		case <-timer.C:
			panic("Guest response deadline")
		case <-stop:
			need(boot != "", "interrupted during boot")
			finish()
		case raw, ok := <-input:
			if !ok {
				finish()
				continue
			}
			q, err := parse(raw, a.session, boot)
			if err != nil {
				emit(record{"schema": schema, "state": "rejected", "session": a.session, "bootId": boot, "failure": err.Error()})
				continue
			}
			if q.Method == "STOP" {
				finish()
				continue
			}
			if status, body := gate.control(q); status != 0 {
				emit(record{"schema": schema, "state": "response", "id": q.ID, "session": a.session, "bootId": boot, "http": status, "body": body, "etag": "", "location": ""})
				continue
			}
			pending = q.ID
			input = nil
			timer.Reset(25 * time.Second)
			send(raw)
		case v, ok := <-lines:
			if !ok {
				need(stopped, "Guest exited unexpectedly")
				done := make(chan error, 1)
				go func() { done <- c.Wait() }()
				select {
				case err := <-done:
					waited = true
					must(err)
				case <-time.After(8 * time.Second):
					c.Process.Kill()
					<-done
					waited = true
					panic("poweroff deadline")
				}
				emit(record{"schema": schema, "state": "stopped", "session": a.session, "bootId": boot, "cleanup": "reaped"})
				return
			}
			need(v["session"] == a.session && v["schema"] == schema, "invalid Guest frame")
			switch v["state"] {
			case "bound":
				bootID, _ := v["bootId"].(string)
				kernelBoot, _ := v["kernelBootId"].(string)
				need(boot == "" && bootID != "" && v["approval"] == a.p.approval() && v["buildId"] == executableID && v["contract"] == contract && kernelBoot != "", "identity mismatch")
				if gate != nil {
					v["channel"] = gate.status()
				}
				boot = bootID
				timer.Stop()
				input = requests
				emit(v)
			case "response":
				need(pending != "" && v["id"] == pending && v["bootId"] == boot, "response mismatch")
				pending = ""
				if !ending {
					timer.Stop()
					input = requests
				}
				emit(v)
			case "drained":
				need(ending && !stopped && pending == "" && v["bootId"] == boot, "unexpected drain")
				stopped = true
			default:
				panic(fmt.Sprint("Guest refused: ", v["failure"]))
			}
		}
	}
}

func main() {
	if os.Getpid() == 1 && os.Args[0] == "/peer-init" {
		guestMain()
		return
	}
	var a adapter
	defer func() {
		if r := recover(); r != nil {
			emit(record{"schema": schema, "session": a.session, "state": "failed", "failure": fmt.Sprint(r)})
			os.Exit(1)
		}
	}()
	if imageSupervisor != "" {
		const dir = "/opt/mapsim"
		const manager = dir + "/control"
		need(os.Geteuid() != 0, "non-root required")
		need(digest(file(manager, 8<<20)) == imageSupervisor, "wrong image supervisor")
		args := imageDispatch(os.Args, dir)
		if args == nil {
			must(syscall.Exec(manager, append([]string{manager}, os.Args[1:]...), os.Environ()))
			return
		}
		os.Args = args
	}
	need(len(os.Args) >= 2, "expected plan or attach")
	action := os.Args[1]
	fs := flag.NewFlagSet("mapsim-peer", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&a.dir, "guest", "", "verified Guest installation")
	endpoint := fs.String("endpoint", "", "IPSP endpoint")
	profile := fs.String("profile", "", "synthetic profile")
	approved := fs.String("approved", "", "caller-approved plan digest")
	mac := fs.String("peer-mac", "", "pinned single-peer Ethernet address")
	fs.StringVar(&a.channelDir, "channel-dir", "", "private channel directory")
	fs.IntVar(&a.fd, "peer-fd", -1, "inherited peer channel")
	fs.DurationVar(&a.lifetime, "timeout", 5*time.Minute, "session lifetime")
	need(fs.Parse(os.Args[2:]) == nil && fs.NArg() == 0 && (action == "plan" || action == "attach"), "invalid flags")
	supplied := map[string]bool{}
	for i := 2; i < len(os.Args); i++ {
		key, _, inline := strings.Cut(strings.TrimLeft(os.Args[i], "-"), "=")
		need(!supplied[key] && (action != "plan" || key == "profile" || key == "endpoint" || key == "peer-mac"), "duplicate or inapplicable flag")
		supplied[key] = true
		if !inline {
			i++
		}
	}
	if imageSupervisor != "" {
		need(supplied["peer-mac"] && !supplied["peer-fd"], "image requires a private channel")
	}
	a.raw = file(*endpoint, 64<<10)
	a.profile = file(*profile, 1<<20)
	p, e := inspect(a.raw, a.profile)
	must(e)
	if supplied["peer-mac"] {
		p.Channel, e = external(*mac)
		must(e)
	}
	a.p = p
	if action == "plan" {
		emit(record{"state": "planned", "plan": p, "approval": p.approval()})
		return
	}
	need(*approved == p.approval() && a.dir != "" && a.lifetime >= time.Second && a.lifetime <= 24*time.Hour && os.Geteuid() != 0, "unapproved session")
	need(staticBuild(), "rebuild with CGO_ENABLED=0")
	if p.Channel != nil {
		need(!supplied["peer-fd"] && a.channelDir != "", "expected only channel-dir with peer-mac")
	} else {
		need(!supplied["channel-dir"], "peer-mac required with channel-dir")
		must(checkChannel(a.fd))
		syscall.CloseOnExec(a.fd)
	}
	a.dir, e = filepath.Abs(a.dir)
	must(e)
	preflight(a.dir)
	a.session = newID()
	a.launch()
}

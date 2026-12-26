// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Fixed qualification Guest and bounded private Ethernet/serial session.
// SPDX-AI-Date: 2026-12-26

//go:build linux && amd64

// Command guest-worker runs only the pinned D1 synthetic peer. There is no
// network listener, site configuration, arbitrary device or command argument.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"syscall"
	"time"
)

const (
	kernel    = "7.0.0-14-generic"
	controlID = "4bd35e41d4cda3187c50d68d7fa176cb3b2944f37414d0437a774766b58c7fab"
	runtimeID = "39b9bb58cc6a1a54340fe1c668ace9341c2e0a74d1f13df0f3b79a2c476373f4"
	buildID   = "9d0cbb6dfa5c2dc8961e0b607237d33952c2e60be8302c3f0ee27905adde46f7"
	coreID    = "14149884d58f9972eadbf5d8f3042eef272720ac0cc78bb2c3aedd35731da15b"
	driverID  = "97bdb657d2b2cf7e19dc95e796a50670272eeae979ebcc9f21d33212cf16096a"
	pairID    = "dc3610ca17c09f9b82924f1e7a596cd8ee402a664c2da40876878c8b66816a94"
	duplexID  = "9489ca363f1ef173ecdff5de94a4394fd2c3136e15e663b4cf5d19611078ca13"
	multiID   = "d96b33adde761c6ad502f37b1f10b0f8cb5ae1c4f90fa778bcc2c53ee9443c0d"
	limitsID  = "cb3597bc61b5da1656d65aff99383bf03d4e6628ac2f163653fc45dc5af9a6bd"
	maxFrame  = 1514
)

var plans = map[string]string{
	"duplex":   "",
	"inbound":  "52d639e735ad81042ecbdb9e5529ffc7e6207b8d5e1765cc6fa34c93968092da",
	"outbound": "61d249b305727cc37a230df7ca5aeeeca766b01a7adf313d59bf4d5928b8b770",
}
var command = regexp.MustCompile("^(begin|reconnect|respond|connect|disconnect|stop|(expect-result|expect-error|take|result|error|silence) (query|deliver|submit|lookup|report|ready|alert))$")
var challenge = regexp.MustCompile("^[0-9a-f]{64}$")

func require(ok bool, reason string) {
	if !ok {
		panic(reason)
	}
}
func must(e error) {
	if e != nil {
		panic(e)
	}
}
func hash(b []byte) string { v := sha256.Sum256(b); return hex.EncodeToString(v[:]) }

func checked(path, digest string, limit int64, dst io.Writer) *os.File {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	must(e)
	good := false
	defer func() {
		if !good {
			f.Close()
		}
	}()
	st, e := f.Stat()
	must(e)
	require(st.Mode().IsRegular() && st.Size() > 0 && st.Size() <= limit, "bad asset type or size")
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(dst, h), io.LimitReader(f, limit+1))
	must(e)
	require(n == st.Size() && hex.EncodeToString(h.Sum(nil)) == digest, "wrong asset digest")
	_, e = f.Seek(0, io.SeekStart)
	must(e)
	good = true
	return f
}

type installation struct {
	base, guest, rt, engine, proof, nonce string
	limits                                *os.File
}

func isolated(ctx context.Context, path string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, path, args...)
	c.Env = []string{"LANG=C", "HOME=/tmp", "GOMAXPROCS=2"}
	c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return c
}

func (i *installation) qemu(ctx context.Context, extra []*os.File, args ...string) *exec.Cmd {
	flags := []string{"--inhibit-cache", "--library-path", i.rt + "/lib"}
	if i.limits != nil {
		flags = append(flags, "--preload", fmt.Sprintf("/proc/self/fd/%d", 3+len(extra)))
		extra = append(extra, i.limits)
	}
	flags = append(flags, i.rt+"/qemu")
	c := isolated(ctx, i.rt+"/lib/ld-linux-x86-64.so.2", append(flags, args...)...)
	c.Dir = i.rt
	c.ExtraFiles = extra
	return c
}

func (i *installation) verify(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, 25*time.Second)
	defer cancel()
	ctl := i.guest + "/control"
	checked(ctl, controlID, 8<<20, io.Discard).Close()
	out, e := isolated(ctx, ctl, "preflight").Output()
	var report struct{ State, RuntimeManifest, BuildID string }
	require(e == nil && json.Unmarshal(out, &report) == nil && report.State == "verified" && report.RuntimeManifest == runtimeID && report.BuildID == buildID, "D1 verification failed")
	if i.engine == "compat" {
		// No path from the wire or environment. Keep the verified descriptor
		// until QEMU exits, and never change the system loader configuration.
		i.limits = checked(i.base+"/limits.so", limitsID, 64<<10, io.Discard)
	}
	out, e = i.qemu(ctx, nil, "--version").Output()
	require(e == nil && bytes.HasPrefix(out, []byte("QEMU emulator version 10.2.1 ")), "QEMU startup failed")
}

type event struct {
	tag  byte
	data []byte
}

func readFrame(r io.Reader) ([]byte, error) {
	var header [4]byte
	if _, e := io.ReadFull(r, header[:]); e != nil {
		return nil, e
	}
	n := binary.BigEndian.Uint32(header[:])
	if n < 14 || n > maxFrame {
		return nil, errors.New("invalid frame size")
	}
	b := make([]byte, n)
	_, e := io.ReadFull(r, b)
	return b, e
}

func decodeFrame(raw []byte) ([]byte, error) {
	decoded, e := base64.StdEncoding.Strict().DecodeString(string(raw))
	if e != nil || len(decoded) < 14 || len(decoded) > maxFrame || bytes.ContainsAny(raw, "\r\n") {
		return nil, errors.New("invalid Ethernet record")
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(decoded))), decoded...), nil
}

func frameStream(wire io.Reader, q chan<- event) {
	for {
		frame, e := readFrame(wire)
		if e != nil {
			if e != io.EOF {
				q <- event{}
			}
			return
		}
		q <- event{'F', []byte(base64.StdEncoding.EncodeToString(frame))}
	}
}

func readLines(r io.Reader, serial bool, q chan<- event) {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 4096), 4096)
	for s.Scan() {
		b := s.Bytes()
		if serial {
			if bytes.HasPrefix(b, []byte("D1 ")) {
				q <- event{'S', bytes.Clone(b[3:])}
			}
		} else {
			q <- event{'I', bytes.Clone(b)}
		}
	}
	q <- event{}
}

func post(tag byte, b []byte) {
	require(len(b)+2 <= 4096, "large envelope")
	_, e := os.Stdout.Write(append(append([]byte{tag}, b...), '\n'))
	must(e)
}

func (i *installation) run(ctx context.Context, plan string) {
	initrd, e := os.CreateTemp("", "mapsim-pair-*")
	must(e)
	defer initrd.Close()
	must(os.Remove(initrd.Name()))
	name, overlay := "duplex.cpio", duplexID
	if plan != "" {
		name, overlay = "multi.cpio", multiID
	}
	checked(i.guest+"/core.cpio", coreID, 40<<20, initrd).Close()
	checked(i.rt+"/drivers.cpio", driverID, 16<<20, initrd).Close()
	checked(i.base+"/"+name, overlay, 16<<20, initrd).Close()
	_, e = initrd.Seek(0, 0)
	must(e)
	fds, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	must(e)
	wire := os.NewFile(uintptr(fds[0]), "local")
	link := os.NewFile(uintptr(fds[1]), "guest")
	defer wire.Close()
	defer link.Close()
	line := "console=ttyS0 loglevel=3 panic=-1 random.trust_cpu=on ipv6.disable=1 mapsim.sctp_lab=1 mapsim.role=peer mapsim.kernel=" + kernel + " mapsim.nonce=" + i.nonce + " mapsim.ipsp_sha256=" + pairID
	if plan != "" {
		line += " mapsim.multi=" + plan
	}
	c := i.qemu(ctx, []*os.File{initrd, link},
		"-L", i.rt+"/firmware", "-bios", i.rt+"/bios", "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-smp", "2", "-m", "1024",
		"-no-reboot", "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "stdio", "-kernel", i.rt+"/kernel",
		"-initrd", "/proc/self/fd/3", "-netdev", "socket,id=peer,fd=4", "-device", "e1000,netdev=peer,romfile=,mac=52:54:00:00:01:02", "-append", line)
	in, e := c.StdinPipe()
	must(e)
	out, e := c.StdoutPipe()
	must(e)
	c.Stderr = os.Stderr
	must(c.Start())
	defer func() {
		if c.ProcessState == nil {
			c.Process.Kill()
			c.Wait()
		}
	}()
	link.Close()
	q := make(chan event, 64)
	go readLines(out, true, q)
	go readLines(os.Stdin, false, q)
	go frameStream(wire, q)
	boot := ""
	stopping := false
	for {
		select {
		case <-ctx.Done():
			panic("session ended")
		case v := <-q:
			switch v.tag {
			case 'I':
				require(boot != "" && len(v.data) >= 2, "early or empty input")
				msg := v.data[1:]
				switch v.data[0] {
				case 'C':
					require(!stopping && command.Match(msg), "unexpected step")
					stopping = string(msg) == "stop"
					_, e = in.Write(append(msg, '\n'))
					must(e)
				case 'F':
					packet, err := decodeFrame(msg)
					must(err)
					_, err = wire.Write(packet)
					must(err)
				default:
					panic("invalid input")
				}
			case 'F':
				post('F', v.data)
			case 'S':
				var msg map[string]any
				must(json.Unmarshal(v.data, &msg))
				id, _ := msg["kernelBootId"].(string)
				require(msg["nonce"] == i.nonce && msg["role"] == "peer" && msg["buildId"] == buildID && len(id) == 36, "incorrect Guest identity")
				if msg["state"] == "booted" {
					require(boot == "" && msg["kernel"] == kernel, "incorrect Guest boot")
					boot = id
					msg["hostProof"] = i.proof
					msg["overlay"] = overlay
					msg["engine"] = i.engine
					msg["runtimeManifest"] = runtimeID
					v.data, e = json.Marshal(msg)
					must(e)
				}
				require(boot == id, "Guest boot changed")
				if msg["state"] == "stopped" {
					require(stopping, "unrequested stop")
					must(c.Wait())
					post('S', v.data)
					return
				}
				post('S', v.data)
			default:
				panic("closed or invalid provider stream")
			}
		}
	}
}

func execute() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	require(os.Geteuid() != 0 && len(os.Args) == 4, "expected mode, case and challenge")
	mode, which, nonce := os.Args[1], os.Args[2], os.Args[3]
	plan, known := plans[which]
	require((mode == "native" || mode == "compat") && (known || which == "check") && challenge.MatchString(nonce), "invalid options")
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP, os.Interrupt)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, 240*time.Second)
	defer stop()
	exe, e := os.Executable()
	must(e)
	base := filepath.Dir(exe)
	guest := filepath.Join(filepath.Dir(base), "guest")
	host, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	must(e)
	require(len(host) == 37, "host identity")
	i := installation{base: base, guest: guest, rt: guest + "/runtime", nonce: nonce[:32], engine: mode, proof: hash(append([]byte(nonce), host...))}
	defer func() {
		if i.limits != nil {
			i.limits.Close()
		}
	}()
	i.verify(ctx)
	if which == "check" {
		fmt.Println(i.proof)
		return
	}
	i.run(ctx, plan)
}

func main() {
	defer func() {
		if r := recover(); r != nil {
			if reason, ok := r.(string); ok {
				fmt.Fprintln(os.Stderr, reason)
			} else {
				fmt.Fprintln(os.Stderr, "fixed Guest worker failed")
			}
			os.Exit(2)
		}
	}()
	execute()
}

# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Explicit single-peer deployment and isolated cross-host qualification.
# SPDX-AI-Date: 2026-12-25

"""Direct Guest-to-Guest qualification. Only the fixed test Guest can be started here."""
import argparse
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import runpy
import secrets
import resource
import signal
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
suite = runpy.run_path(str(HERE / "test_channel.py"))
require = suite["require"]
sha = lambda b: hashlib.sha256(b).hexdigest()


def proof(nonce):
    raw = Path("/proc/sys/kernel/random/boot_id").read_bytes()
    require(len(raw) == 37, "missing host boot")
    return sha(nonce.encode() + raw)


def lines(fd, limit=4096):
    buf = b""
    while chunk := os.read(fd, 8192):
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            require(len(line) <= limit, "oversized line")
            yield line
        require(len(buf) <= limit, "unterminated line")


def command(text):
    return bool(re.fullmatch(r"(begin|reconnect|respond|connect|disconnect|stop|"
                             r"(expect-result|expect-error|take|result|error|silence) "
                             r"(query|deliver|submit|lookup|report|ready|alert))", text))


class Cable:
    # Two independent streams. The Ethernet path remains subject to
    # mapsim-peer's allow-list. Only fixture steps can reach the serial port.
    def __init__(self, wire, rx, tx, tag):
        self.wire, self.rx, self.tx, self.tag = wire, rx, tx, tag
        self.lock = threading.Lock()
        self.inbox = queue.Queue(maxsize=64)
        self.deadline = time.monotonic() + 240
        self.reads = self.writes = 0
        self.closed = threading.Event()

    def start(self, fn):
        def task():
            try:
                fn()
            except Exception:
                self.end()
        threading.Thread(target=task, daemon=True).start()

    def end(self):
        self.closed.set()
        # A provider EOF must reach the adapter even when the caller is
        # still polling receipts and has not exited the context manager.
        with contextlib.suppress(OSError):
            self.wire.shutdown(socket.SHUT_RDWR)
        with contextlib.suppress(queue.Full):
            self.inbox.put_nowait(None)

    def post(self, tag, payload):
        data = tag + payload + b"\n"
        require(len(data) <= 4096 and b"\n" not in payload, "invalid envelope")
        with self.lock:
            require(not self.closed.is_set(), "transport ended")
            while data:
                n = os.write(self.tx, data)
                require(n > 0, "write failed")
                data = data[n:]

    def frames(self):
        with self.wire.makefile("rb") as f:
            while prefix := f.read(4):
                n = int.from_bytes(prefix, "big")
                require(len(prefix) == 4 and 14 <= n <= 1514, "frame length")
                frame = f.read(n)
                require(len(frame) == n, "truncated frame")
                self.post(b"F", base64.b64encode(frame))
                self.writes += 1

    def receive(self):
        for row in lines(self.rx):
            if row[:1] == b"F":
                data = base64.b64decode(row[1:], validate=True)
                require(14 <= len(data) <= 1514, "frame length")
                self.wire.sendall(len(data).to_bytes(4, "big") + data)
                self.reads += 1
            else:
                require(row[:1] == self.tag, "wrong channel")
                self.inbox.put_nowait((self.tag, row[1:]))
        self.end()

    def take(self):
        item = self.inbox.get(timeout=max(0, self.deadline - time.monotonic()))
        require(item is not None, "provider stream closed")
        return item

    def close(self):
        self.end()
        self.wire.close()


def runtime_check(guest):
    control = guest / "control"
    require(not control.is_symlink() and sha(control.read_bytes()) == suite["support"]["D1_CONTROL"], "wrong D1")
    sp.run([control, "preflight"], stdout=sp.DEVNULL, timeout=12, check=True)
    # An intact runtime is not evidence of host compatibility.
    rt = guest / "runtime"
    probe = sp.run([rt / "lib/ld-linux-x86-64.so.2", "--inhibit-cache", "--library-path",
                    rt / "lib", rt / "qemu", "--version"], cwd=rt, env={"LANG": "C", "HOME": "/tmp"},
                   timeout=12, capture_output=True)
    require(probe.returncode == 0 and probe.stdout.startswith(b"QEMU emulator version "),
            "D1 verified but QEMU cannot start on this host")


def worker(direction, nonce):
    require(os.geteuid() != 0 and re.fullmatch("[a-f0-9]{64}", nonce), "invalid worker")
    guest = HERE.parent / "guest"
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    runtime_check(guest)
    if direction == "check":
        print(proof(nonce), flush=True)
        return
    multi = suite["multi"]
    name, digest = (("duplex", suite["base"]["FIXTURE"]) if direction == "duplex"
                    else ("multi", multi["FIXTURE"]))
    overlay = (HERE / (name + ".cpio")).read_bytes()
    require(sha(overlay) == digest, "unexpected fixture")
    with tempfile.TemporaryDirectory() as tmp:
        left, right = socket.socketpair()
        with left, right:
            initrd = Path(tmp) / "guest.cpio"
            cmd = suite["support"]["fixture_command"](guest, initrd, right, {"endpointDigest": multi["PAIR"]})
            if name == "multi":
                cmd[-1] += " mapsim.multi=" + multi["PINS"][direction]
            with initrd.open("ab") as f:
                f.write(overlay)
            cable = Cable(left, 0, 1, b"C")
            with sp.Popen(cmd, pass_fds=(right.fileno(),), stdin=sp.PIPE, stdout=sp.PIPE, bufsize=0) as p:
                right.close()
                try:
                    def serial():
                        for line in lines(p.stdout.fileno(), 16384):
                            if line.startswith(b"D1 "):
                                cable.inbox.put_nowait((b"S", line[3:]))
                        cable.inbox.put_nowait(None)
                    for fn in (cable.frames, cable.receive, serial):
                        cable.start(fn)
                    while True:
                        tag, data = cable.take()
                        if tag == b"C":
                            require(command(data.decode("ascii")), "unknown qualification step")
                            require(p.stdin.write(data + b"\n") == len(data) + 1, "command failed")
                        else:
                            msg = json.loads(data)
                            require("mapsim.nonce=" + msg["nonce"] in cmd[-1].split()
                                    and msg["role"] == "peer", "wrong guest session")
                            if msg["state"] == "booted":
                                msg["hostProof"] = proof(nonce)
                                msg["overlay"] = digest
                            if msg["state"] == "stopped":
                                require(p.wait(timeout=15) == 0, "peer not reaped")
                            cable.post(b"S", json.dumps(msg).encode())
                            if msg["state"] == "stopped":
                                return
                finally:
                    cable.close()
                    if p.poll() is None:
                        p.kill()
                        p.wait(timeout=8)


ENGINES = ("python", "native", "compat")
LIMITS = "cb3597bc61b5da1656d65aff99383bf03d4e6628ac2f163653fc45dc5af9a6bd"
RUNTIME = "39b9bb58cc6a1a54340fe1c668ace9341c2e0a74d1f13df0f3b79a2c476373f4"


def worker_command(root, ssh, direction, nonce, engine="python"):
    require(engine in ENGINES and direction in ("duplex", "inbound", "outbound", "check")
            and re.fullmatch("[0-9a-f]{64}", nonce), "invalid fixed worker arguments")
    require(re.fullmatch(r"/[A-Za-z0-9_./-]+", str(root)) and ".." not in root.parts
            and str(root) != "/" and str(root) == os.path.normpath(str(root)), "invalid installation root")
    base = root / "controller"
    if engine != "python":
        # Only the peer payload is required on the second host. Verify each
        # file against the already approved controller-side installation.
        approved = runpy.run_path(str(HERE / "deploy.py"))["approved"]
        names = ["guest-worker", "duplex.cpio", "multi.cpio"]
        if engine == "compat":
            names.append("limits.so")
        sums = {name: sha(approved(name)) for name in names}
        require(sums.get("limits.so", LIMITS) == LIMITS, "unapproved compatibility asset")
        if not ssh:
            require(base == base.resolve(), "unexpected installation root")
            for name, digest in sums.items():
                path = base / name
                require(not path.is_symlink() and path.is_file() and path.stat().st_size <= 16 << 20
                        and sha(path.read_bytes()) == digest, "wrong peer asset")
            return [base / "guest-worker", engine, direction, nonce]
        checks = "".join(f"test -f {name}; test ! -L {name}; "
                         f"echo '{digest}  {name}' | sha256sum -c - >/dev/null; "
                         for name, digest in sums.items())
        return [*ssh, f'set -eu; umask 077; ulimit -c 0; test "$(id -u)" -ne 0; cd {base}; '
                f'test "$(pwd -P)" = "{base}"; {checks}exec ./guest-worker {engine} {direction} {nonce}']
    expected = sha((HERE / "SHA256SUMS").read_bytes())
    if not ssh:
        require(base == base.resolve() and sha((base / "SHA256SUMS").read_bytes()) == expected,
                "wrong local bundle")
        sp.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"], cwd=base, check=True, timeout=12)
        return [sys.executable, "-IB", base / "guest_pair.py", direction, nonce]
    return [*ssh, f"set -eu; test $(id -u) -ne 0; "
            "command -v python3 >/dev/null || { echo 'Python 3 required on peer' >&2; exit 2; }; "
            f"cd {base}; "
            f"echo '{expected}  SHA256SUMS' | sha256sum -c - >/dev/null; "
            "sha256sum -c SHA256SUMS >/dev/null; "
            f"exec python3 -IB guest_pair.py {direction} {nonce}"]


class RemoteGuest:
    def __init__(self, proc, wire, nonce, direction, remote, engine="python"):
        self.engine = engine
        self.proc, self.nonce, self.remote = proc, nonce, remote
        self.boot = None
        self.overlay = suite["base"]["FIXTURE"] if direction == "duplex" else suite["multi"]["FIXTURE"]
        c = self.cable = Cable(wire, proc.stdout.fileno(), proc.stdin.fileno(), b"S")
        c.start(c.frames)
        c.start(c.receive)

    def read(self, state):
        msg = json.loads(self.cable.take()[1])
        require(msg["state"] == state, "unexpected guest response")
        if not self.boot:
            value = msg["hostProof"]
            require(state == "booted" and msg["kernel"] == "7.0.0-14-generic"
                    and msg["overlay"] == self.overlay and re.fullmatch("[0-9a-f]{64}", value)
                    and (value != proof(self.nonce)) == self.remote, "wrong guest identity or location")
            if self.engine != "python":
                require(msg["engine"] == self.engine and msg["runtimeManifest"] == RUNTIME
                        and msg["nonce"] == self.nonce[:32], "unverified worker or runtime")
            self.boot = msg
        require(all(msg[k] == self.boot[k] for k in ("nonce", "role", "kernelBootId", "buildId")), "stale guest")
        if state == "stopped":
            require(self.proc.wait(timeout=15) == 0, "guest cleanup failed")
            self.cable.close()
        return msg

    def write(self, text):
        require(command(text), "unexpected command")
        self.cable.post(b"C", text.encode("ascii"))

    def evidence(self, cut=False):
        require(self.cable.reads and self.cable.writes and self.proc.returncode == (2 if cut else 0),
                "unexpected full-guest exit")
        return dict(schema="mapsim.pair.v1", sctp="separate-host-guests" if self.remote else "two-local-guests",
                    placement="ssh-guest" if self.remote else "local-guest", differentHostBoot=self.remote,
                    peer="full-guest", engine=self.engine, framesIn=self.cable.reads, framesOut=self.cable.writes, cleanup="confirmed")


@contextlib.contextmanager
def provider(wire, direction, ssh, root, engine="python"):
    nonce = secrets.token_hex(32)
    with wire, sp.Popen(worker_command(root, ssh, direction, nonce, engine),
                        stdin=sp.PIPE, stdout=sp.PIPE, bufsize=0) as p:
        peer = RemoteGuest(p, wire, nonce, direction, bool(ssh), engine)
        try:
            yield peer
        finally:
            peer.cable.close()
            if p.poll() is None:
                p.stdin.close()
                try:
                    p.wait(timeout=15)
                except sp.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=5)


if __name__ == "__main__":
    def stop(*_):
        raise SystemExit(2)
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, stop)
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("direction", choices=("check", "duplex", "inbound", "outbound"))
    cli.add_argument("nonce")
    args = cli.parse_args()
    worker(args.direction, args.nonce)

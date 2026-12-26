# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Explicit single-peer deployment and isolated cross-host qualification.
# SPDX-AI-Date: 2026-12-25

"""Private single-peer qualification. Select local or SSH explicitly, with no automatic fallback."""
import argparse
import base64
import contextlib
import json
import os
from pathlib import Path
import queue
import re
import resource
import runpy
import secrets
import stat
import subprocess as sp
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
deploy = runpy.run_path(str(HERE / "deploy.py"))
lab = runpy.run_path(str(HERE / "test_channel.py"))
require = lab["require"]
sha = deploy["sha"]
approved = deploy["approved"]
SCHEMA = "mapsim.pair.v1"
TRANSPORT = "49c2d660e40045da9c9b4a5a627db5264732e890e48e53fd6d72964332f218c9"
PEERS = {"duplex": "06f843cf5fc3b6631ef0b6076702e08152cfef693332492a9ae54a7e91bb8b91",
         "multi": "495188f2c879fbfaa85e8ceff502651f5a18b18b58c7dbe571bd83087e2b49e2"}


def target(config, host):
    require(re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,62}", host), "use a single SSH alias")
    st = config.lstat()
    require(config == config.resolve() and stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
            and not st.st_mode & 0o077, "use a private absolute SSH configuration")
    return ["ssh", "-T", "-F", config, "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
            "-oUpdateHostKeys=no", "-oForwardAgent=no", "-oForwardX11=no", "-oClearAllForwardings=yes",
            "-oPermitLocalCommand=no", "-oConnectTimeout=15", "-oServerAliveInterval=10",
            "-oServerAliveCountMax=3", host]


def bootstrap(payload):
    # The only interpolations are a length and a digest of the pinned executable.
    # Nothing after the executable is sent until the fixed READY record arrives.
    return """set -eu
umask 077
ulimit -c 0
test "$(id -u)" -ne 0
test "$(uname -sm)" = "Linux x86_64"
dir=$(mktemp -d /var/tmp/mapsim-pair.XXXXXXXXXXXX)
trap 'rm -f -- "$dir/peer" && rmdir -- "$dir"' EXIT
trap 'exit 1' HUP INT TERM
head -c %d > "$dir/peer"
echo "%s  $dir/peer" | sha256sum -c - >/dev/null
chmod 700 "$dir/peer"
echo READY
"$dir/peer"
rm -- "$dir/peer"
rmdir -- "$dir"
trap - EXIT HUP INT TERM
echo CLEAN
""" % (len(payload), sha(payload))


def host_proof(nonce):
    return sha(nonce.encode() + Path("/proc/sys/kernel/random/boot_id").read_bytes())


def validate_hello(record, nonce, direction, digest, remote):
    identity = record.get("host", "")
    require(record.get("schema") == SCHEMA and record.get("state") == "identified"
            and record.get("sequence") == 0 and record.get("nonce") == nonce
            and record.get("direction") == direction and record.get("executable") == digest
            and re.fullmatch("[0-9a-f]{64}", identity)
            and (identity != host_proof(nonce)) == remote, "unverified peer identity or placement")


class Stream:
    def __init__(self, proc):
        self.proc = proc
        self.lines = queue.Queue(maxsize=32)
        self.deadline = time.monotonic() + 240
        threading.Thread(target=self.pump, daemon=True).start()

    def pump(self):
        try:
            while True:
                line = self.proc.stdout.readline(4097)
                if not line or len(line) > 4096 or not line.endswith(b"\n"):
                    break
                self.lines.put_nowait(line[:-1])
        except (ValueError, OSError, queue.Full):
            pass
        finally:
            with contextlib.suppress(queue.Full):
                self.lines.put_nowait(None)

    def take(self):
        entry = self.lines.get(timeout=max(0.0, min(65, self.deadline - time.monotonic())))
        require(entry is not None, "peer disconnected")
        return entry

    def write(self, text):
        require("\n" not in text and len(text) <= 2046, "peer command length")
        self.proc.stdin.write(text.encode("ascii") + b"\n")
        self.proc.stdin.flush()


def valid_request(request):
    if request in ("open", "read", "close", "abort"):
        return True
    if not re.fullmatch(r"write [01] [A-Za-z0-9+/=]{4,1600}", request):
        return False
    return 0 < len(base64.b64decode(request[8:], validate=True)) <= 1200


class Peer:
    def __init__(self, stream, guest, boot, nonce, remote):
        self.stream, self.guest, self.boot = stream, guest, boot
        self.proc, self.nonce, self.remote = stream.proc, nonce, remote
        self.sequence = self.reads = self.writes = self.associations = 0
        self.cleaned = False

    def write(self, text):
        self.stream.write(text)

    def exchange(self, request):
        require(self.sequence <= 512 and valid_request(request), "invalid transport operation")
        self.guest.write(request)
        r = self.guest.read("transferred")
        require(r["sequence"] == self.sequence and all(r[k] == self.boot[k] for k in
                ("nonce", "role", "buildId", "kernelBootId")), "wrong transport identity")
        answer = "ok"
        if request == "read":
            answer = f'{r["stream"]} {r["data"]}'
            require(valid_request("write " + answer), "invalid transport response")
            self.reads += 1
        elif request.startswith("write "):
            self.writes += 1
        elif request == "open":
            self.associations += 1
        self.write(f"{self.sequence} {answer}")

    def read(self, state):
        if state == "booted":
            return self.boot
        while True:
            msg = json.loads(self.stream.take())
            require(msg["nonce"] == self.nonce, "stale endpoint")
            if msg["state"] == "exchange":
                self.sequence += 1
                require(msg["sequence"] == self.sequence, "wrong sequence")
                self.exchange(msg["request"])
                continue
            require(msg["state"] == state and msg["sequence"] == self.sequence, "unexpected peer state")
            if state == "stopped":
                self.guest.write("stop")
                end = self.guest.read("stopped")
                require(end["nonce"] == self.boot["nonce"] and self.guest.proc.wait(timeout=15) == 0,
                        "transport cleanup")
                if self.remote:
                    require(self.stream.take() == b"CLEAN", "remote cleanup not confirmed")
                require(self.stream.proc.wait(timeout=15) == 0, "peer exit")
                self.cleaned = True
            return msg

    def evidence(self):
        require(self.cleaned and self.reads > 0 and self.writes > 0, "incomplete session")
        return dict(schema=SCHEMA, placement="ssh" if self.remote else "local",
                    differentHostBoot=self.remote, sctp="two-local-guests", peer="M3UA/SCCP/TCAP/MAP",
                    reads=self.reads, writes=self.writes, associations=self.associations, cleanup="confirmed")


@contextlib.contextmanager
def endpoint(direction, ssh):
    label = "duplex" if direction == "duplex" else "multi"
    name = "pair-" + label
    payload = approved(name)
    require(sha(payload) == PEERS[label], "unapproved synthetic peer")
    cmd = [*ssh, bootstrap(payload)] if ssh else [HERE / name]
    with sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE) as p:
        stream = Stream(p)
        writer = None
        try:
            if ssh:
                # Do not let an unresponsive SSH command block the caller on the upload.
                def send():
                    with contextlib.suppress(OSError, ValueError):
                        p.stdin.write(payload)
                        p.stdin.flush()
                writer = threading.Thread(target=send, daemon=True)
                writer.start()
                require(stream.take() == b"READY", "staging failed")
            nonce = secrets.token_hex(32)
            stream.write(f"{SCHEMA} {direction} {nonce}")
            validate_hello(json.loads(stream.take()), nonce, direction, sha(payload), bool(ssh))
            yield stream, nonce
        finally:
            if p.poll() is None:
                try:
                    if writer and writer.is_alive():
                        p.kill()
                        writer.join(timeout=3)
                    p.stdin.close()
                    p.wait(timeout=8)
                except (OSError, sp.TimeoutExpired):
                    p.kill()
                    p.wait(timeout=5)


@contextlib.contextmanager
def provider(guest, work, wire, direction, connection):
    stream, nonce, remote = connection
    initrd = work / "transport.cpio"
    cmd = lab["support"]["fixture_command"](guest, initrd, wire, {"endpointDigest": lab["multi"]["PAIR"]})
    overlay = approved("transport.cpio")
    require(sha(overlay) == TRANSPORT, "wrong transport")
    with initrd.open("ab") as f:
        f.write(overlay)
    with wire, lab["process"](cmd, wire, "D1 ") as transport:
        boot = transport.read("booted")
        require("mapsim.nonce=" + boot["nonce"] in cmd[-1].split() and boot["kernel"] == "7.0.0-14-generic",
                "unexpected transport boot")
        stream.write("start " + nonce)
        yield Peer(stream, transport, boot, nonce, remote)


def cut_stream(session, peer):
    """Close our worker's control input, leaving the local controller running."""
    base = lab["base"]
    remote = peer.read("booted")
    require(remote["kernelBootId"] != session.boot["kernelBootId"] and remote["role"] == "peer"
            and remote["buildId"] == session.plan["buildId"], "wrong independent peer")
    api = session.api
    path = "nodes/home/rules"
    api(path, method="PUT", ifMatch=api(path)["etag"],
        body=json.loads((base["EXAMPLES"] / "hlr-rules.json").read_bytes()))
    peer.write("begin")
    require(peer.read("linked")["generation"] == 1, "inbound setup")
    generation, _ = session.active()
    cursor = session.caps()["cursor"]
    op = base["Call"](session, generation, "cut", "sub-a", timeout=6000, lose=True)
    peer.read("first")
    require(session.link()["pending"] == 1, "expected one in-flight operation")
    peer.proc.stdin.close()
    require(peer.proc.wait(timeout=12) == 2, "expected worker EOF refusal")
    lost = base["until"](lambda: api("channel")["body"], lambda r: r["phase"] == "lost", "stream loss")
    require(lost["reason"] == "disconnected", "wrong loss reason")
    api("preflight", 503, "POST", body={}, expected_code="channel_unavailable")
    api(base["REOPEN"], 503, "POST", generation=generation, body={}, expected_code="channel_unavailable")
    api("commands/submit", 503, "POST", key=secrets.token_hex(16), ifMatch=op.tag,
        body=dict(op.body, correlationId="blocked"), expected_code="channel_unavailable")
    op.finish(session, "timeout")
    op.resolve(session)
    require(op.read(session) == op.terminal, "changed receipt")
    page = api("events?after=" + cursor)["body"]
    events = page["events"]
    require([row["kind"] for row in events] == ["invoke", "completed"]
            and all(row["operationId"] == op.terminal["id"] for row in events)
            and events[-1]["outcome"] == "timeout"
            and not api("events?after=" + page["next"])["body"]["events"], "duplicate or missing terminal")
    session.stop()
    return dict(direction="cut", inFlight=1, resolved=1, terminals=1, outcome="timeout",
                blocked=["preflight", "reopen", "submit"])


def run(args):
    require(os.geteuid() != 0, "run as an ordinary user")
    require(args.local == (args.ssh_config is None), "specify SSH configuration only in SSH mode")
    ssh = target(args.ssh_config, args.host) if args.host else []
    require(args.peer_root or args.peer_engine is None, "worker selection requires a full guest")
    engine = args.peer_engine or "python"
    if args.cut:
        require(args.peer_root and engine in ("native", "compat") and not args.check and not args.only,
                "cut is an independent full-guest static worker case")
        args.only = "duplex"
    guest = args.guest.resolve()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    require(not args.check or not args.only, "check and single-case are separate operations")
    for name in ("mapsim-peer", "pair-duplex", "pair-multi", "transport.cpio", "test_channel.py",
                 "test_peer.py", "test_multi.py", "test_duplex.py", "cases.py", "deploy.py", "guest_pair.py"):
        approved(name)
    remote = runpy.run_path(str(HERE / "guest_pair.py"))
    remote["runtime_check"](guest)
    if args.image:
        deploy["image_id"](args.image, sha(approved("mapsim-peer")))
    if args.check:
        if args.peer_root:
            nonce = secrets.token_hex(32)
            cmd = remote["worker_command"](args.peer_root, ssh, "check", nonce, engine)
            value = sp.check_output(cmd, timeout=45, text=True).strip()
            require(re.fullmatch("[a-f0-9]{64}", value) and (value != host_proof(nonce)) == bool(ssh),
                    "unexpected host placement")
        else:
            for direction in ("duplex", "inbound"):
                with endpoint(direction, ssh) as (stream, nonce):
                    stream.write("check " + nonce)
                    require(json.loads(stream.take()) == dict(nonce=nonce, sequence=0, state="verified"),
                            "wrong verification")
                    if ssh:
                        require(stream.take() == b"CLEAN", "cleanup not confirmed")
                    require(stream.proc.wait(timeout=10) == 0, "verification failed")
        print(json.dumps(dict(state="verified", schema=SCHEMA, differentHostBoot=bool(ssh),
                              peer="full-guest" if args.peer_root else "split",
                              engine=engine if args.peer_root else None, protocolTested=False)))
        return
    for direction in ([args.only] if args.only else ("duplex", "inbound", "outbound")):
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            if args.peer_root:
                def partner(guest, work, wire, selected):
                    return remote["provider"](wire, selected, ssh, args.peer_root, engine)
            else:
                stream, nonce = stack.enter_context(endpoint(direction, ssh))
                def partner(*params):
                    return provider(*params, (stream, nonce, bool(ssh)))
            lab["test"](HERE / "mapsim-peer", guest, HERE, Path(tmp), direction, args.image, HERE / "deploy.py",
                        partner=partner, fault=cut_stream if args.cut else None)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--cut", action="store_true", help="separate in-flight worker EOF test for static peers")
    cli.add_argument("--check", action="store_true", help="check identities and prerequisites without signalling")
    cli.add_argument("--guest", required=True, type=Path)
    cli.add_argument("--image", help="full verified local Docker image ID")
    kind = cli.add_mutually_exclusive_group(required=True)
    kind.add_argument("--split", action="store_true", help="peer handles M3UA and above, both SCTP Guests local")
    kind.add_argument("--peer-root", type=Path, help="explicit second host root containing controller and guest")
    cli.add_argument("--peer-engine", choices=("python", "native", "compat"),
                     help="full peer only, Python by default, or an explicitly selected static worker")
    dest = cli.add_mutually_exclusive_group(required=True)
    dest.add_argument("--local", action="store_true")
    dest.add_argument("--host", help="one approved alias from a private SSH file")
    cli.add_argument("--ssh-config", type=Path)
    cli.add_argument("--only", choices=("duplex", "inbound", "outbound"))
    run(cli.parse_args())

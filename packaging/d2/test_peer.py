# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Local-only one-peer transport qualification with the unmodified D1 synthetic peer.
# SPDX-AI-Date: 2026-12-25

"""No site adapter. Both ends use separate kernels and an anonymous Unix socketpair."""
import argparse
import contextlib
import hashlib
import json
from pathlib import Path
import queue
import secrets
import socket
import subprocess as sp
import tempfile
import threading

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PACKED = (HERE / "examples").is_dir()
EXAMPLES = (HERE if PACKED else ROOT) / "examples"
PROFILE = EXAMPLES / "profile.json" if PACKED else ROOT / "internal/sim/default.json"
APPROVAL = "77d21699bdd71445664bd4e5a8c0a7467b7116e48dfeef0d405602c0c8e40a1d"
D1_CONTROL = "4bd35e41d4cda3187c50d68d7fa176cb3b2944f37414d0437a774766b58c7fab"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


class Channel:
    def __init__(self, proc, prefix=""):
        self.proc, self.prefix = proc, prefix
        self.messages = queue.Queue()
        threading.Thread(target=self.receive, daemon=True).start()

    def receive(self):
        for line in self.proc.stdout:
            if line.startswith(self.prefix):
                self.messages.put(json.loads(line[len(self.prefix):]))
        self.messages.put(None)

    def read(self, state):
        msg = self.messages.get(timeout=65)
        require(msg and msg.get("state") == state, (state, msg))
        return msg

    def write(self, text):
        self.proc.stdin.write(text + "\n")
        self.proc.stdin.flush()


@contextlib.contextmanager
def process(args, link, prefix=""):
    with sp.Popen(args, pass_fds=(link.fileno(),), stdin=sp.PIPE, stdout=sp.PIPE, text=True) as p:
        link.close()
        try:
            yield Channel(p, prefix)
        finally:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=18)
                except sp.TimeoutExpired:
                    p.kill()
                    p.wait()


def fixture_command(guest, initrd, link, plan):
    rt = guest / "runtime"
    initrd.write_bytes((guest / "core.cpio").read_bytes() + (rt / "drivers.cpio").read_bytes())
    return [rt / "lib/ld-linux-x86-64.so.2", "--inhibit-cache", "--library-path", rt / "lib", rt / "qemu",
            "-L", rt / "firmware", "-bios", rt / "bios", "-machine", "pc", "-accel", "tcg",
            "-cpu", "max", "-smp", "2", "-m", "1024", "-no-reboot", "-nodefaults", "-display", "none",
            "-monitor", "none", "-serial", "stdio", "-kernel", rt / "kernel", "-initrd", initrd,
            "-netdev", f"socket,id=peer,fd={link.fileno()}", "-device", "e1000,netdev=peer,romfile=,mac=52:54:00:00:01:02",
            "-append", "console=ttyS0 loglevel=3 panic=-1 random.trust_cpu=on ipv6.disable=1 mapsim.sctp_lab=1 "
            "mapsim.role=peer mapsim.kernel=7.0.0-14-generic mapsim.nonce=" + secrets.token_hex(16)
            + " mapsim.ipsp_sha256=" + plan["endpointDigest"]]


def qualify(app, other, plan):
    bound = app.read("bound")
    peer = other.read("booted")
    require(bound["approval"] == APPROVAL and bound["kernelBootId"] != peer["kernelBootId"]
            and bound["buildId"] == plan["buildId"] and not bound["ready"], "boot identity")
    counter = 0

    def send(method, path, state="response", **params):
        nonlocal counter
        counter += 1
        req = dict(id=str(counter), method=method, path=path, session=bound["session"], bootId=bound["bootId"])
        req.update(params)
        app.write(json.dumps(req, separators=(",", ":")))
        reply = app.read(state)
        require(reply["bootId"] == bound["bootId"] and reply["session"] == bound["session"], "stale reply")
        if state == "response":
            require(reply["id"] == req["id"], "wrong receipt")
        return reply

    def api(method, path, status=200, **params):
        result = send(method, path, **params)
        require(result["http"] == status, (method, path, result["http"]))
        return result

    send("GET", "links", state="rejected", bootId="stale")
    send("GET", "links", state="rejected", session="stale")
    send("POST", "operations", state="rejected", body={})
    send("GET", "../", state="rejected")
    rules = "nodes/home/rules"
    tag = api("GET", rules)["etag"]
    body = json.loads((EXAMPLES / "hlr-rules.json").read_bytes())
    api("PUT", rules, ifMatch=tag, body=body)
    api("PUT", rules, 412, ifMatch=tag, body=body)
    other.write("begin")
    result = other.read("passed")
    require(result["outcome"] == "result", "synthetic exchange failed")
    cap = api("GET", "capabilities")["body"]
    for field in ("contract", "buildId", "profileDigest", "endpointDigest"):
        require(cap[field] == plan[field], field)
    require(cap["bootId"] == bound["bootId"] and cap["ready"] and cap["transport"] == "sigtran"
            and cap["generation"] > 0, "unqualified session")
    req = {"bindingId": "home", "role": "hlr", "procedure": "sri-sm", "direction": "inbound"}
    guard = {"expected": {k: v for k, v in cap.items() if k != "bindings"}, "require": req}
    inbound = api("POST", "preflight", body=guard)["etag"]
    require(inbound, "missing grant")
    req["direction"] = "outbound"
    api("POST", "preflight", 412, body=guard)
    # An inbound grant cannot authorize a query in the other direction.
    op = json.loads((EXAMPLES / "gmsc-sri.json").read_bytes())
    key = secrets.token_hex(16)
    api("POST", "commands/submit", 412, body=op, ifMatch=inbound, key=key)
    canonical = json.dumps(op, sort_keys=True, separators=(",", ":")).encode()
    lookup = dict(bootId=bound["bootId"], contract=cap["contract"],
                  requestDigest=hashlib.sha256(canonical).hexdigest())
    api("POST", "commands/resolve", 410, body=lookup, key=key)
    page = api("GET", "events?limit=100")["body"]
    events = [row for row in page["events"] if row.get("bindingId") == "home" and row["procedure"] == "sri-sm"]
    decisions = [row for row in events if row["kind"] == "result"]
    require(len(decisions) == 1 and decisions[0]["ruleRevision"] == 2, "decision")
    # SRI-SM records a decision. The D1 peer's 'passed' checks the actual
    # result, TCAP transaction, invoke, route and M3UA scope independently.
    require(len(page["events"]) == len(events) == 1 and decisions[0]["inboundId"] and decisions[0]["ruleId"] == "known"
            and decisions[0]["direction"] == "inbound" and decisions[0]["generation"] == cap["generation"],
            "unexpected SRI evidence")
    require(not api("GET", "events?after=" + page["next"])["body"]["events"], "cursor")
    other.write("stop")
    other.read("stopped")
    require(other.proc.wait(timeout=15) == 0, "peer not reaped")
    require(send("STOP", "", "stopped")["cleanup"] == "reaped", "no cleanup confirmation")
    require(app.proc.wait(timeout=20) == 0, "adapter not reaped")
    print(json.dumps({"state": "passed", "contract": cap["contract"], "commands": counter,
                      "independentKernels": True, "result": result["outcome"], "events": len(events),
                      "generation": cap["generation"], "cleanup": "reaped"}))


def lifecycle(tool, guest, flags, method):
    a, b = socket.socketpair()
    with a, b:
        opts = [tool, "attach", "--guest", guest, "--peer-fd", str(a.fileno()), *flags, "--approved", APPROVAL]
        if method == "timeout":
            opts.extend(["--timeout", "1s"])
        with process(opts, a) as app:
            if method == "timeout":
                require(app.read("failed")["failure"] == "session deadline", "timeout cause")
                require(app.proc.wait(timeout=8) != 0, "timeout exit")
            else:
                boot = app.read("bound")
                require(not boot["ready"], "ready without a peer")
                if method == "eof":
                    app.proc.stdin.close()
                else:
                    app.proc.terminate()
                msg = app.read("stopped")
                require(msg["cleanup"] == "reaped" and msg["session"] == boot["session"], "drain")
                require(app.proc.wait(timeout=8) == 0, "cleanup exit")
        b.settimeout(2)
        require(b.recv(1) == b"", "transport still open")
    print(json.dumps({"state": "passed", "cleanup": method}))


def run(tool, guest):
    require(hashlib.sha256((guest / "control").read_bytes()).hexdigest() == D1_CONTROL, "guest install")
    sp.run([guest / "control", "preflight"], stdout=sp.DEVNULL, check=True, timeout=10)
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        endpoint = json.loads((EXAMPLES / "ipsp-hlr-cs.json").read_bytes())
        endpoint.update(local="10.97.0.1:2905", remote="10.97.0.2:2905")
        path = Path(tmp) / "endpoint.json"
        path.write_text(json.dumps(endpoint, sort_keys=True, indent=2) + "\n")
        if PACKED:
            require(path.read_bytes() == (EXAMPLES / "endpoint.json").read_bytes(), "packaged endpoint")
        flags = ["--profile", PROFILE, "--endpoint", path]
        approved = json.loads(sp.check_output([tool, "plan", *flags], timeout=5))
        require(approved["approval"] == APPROVAL, "fixture changed")
        a, b = socket.socketpair()
        stack.callback(a.close)
        stack.callback(b.close)
        opts = [tool, "attach", "--guest", guest, "--peer-fd", str(a.fileno()), *flags]
        refused = sp.run([*opts, "--approved", "0" * 64], pass_fds=(a.fileno(),), timeout=5, capture_output=True)
        require(refused.returncode != 0 and json.loads(refused.stdout)["state"] == "failed", "digest was accepted")
        peer = fixture_command(guest, Path(tmp) / "peer.cpio", b, approved["plan"])
        with process([*opts, "--approved", APPROVAL], a) as app, process(peer, b, "D1 ") as other:
            qualify(app, other, approved["plan"])
        for method in ("timeout", "eof", "sigterm"):
            lifecycle(tool, guest, flags, method)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("guest", type=Path)
    args = parser.parse_args()
    run(args.tool.resolve(), args.guest.resolve())

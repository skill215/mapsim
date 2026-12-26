# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Local single-peer transport and deployment checks on two independent synthetic Guests.
# SPDX-AI-Date: 2026-12-26

"""The default conformance peer stays local. Only pair.py can explicitly supply a separate partner."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import socket
import subprocess as sp
import tempfile
import sys

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE / "test_duplex.py"))
support, require, process = base["support"], base["require"], base["process"]
MAC = "52:54:00:00:01:02"
PIN = "d303d47a948cc509a963bae2110c07242720c7eafae1dbf70e4ac6408f50f4d0"


@contextlib.contextmanager
def launch(cmd):
    with sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE, text=True) as proc:
        try:
            yield support["Channel"](proc)
        finally:
            if proc.poll() is None:
                proc.stdin.close()
                try:
                    proc.wait(timeout=22)
                except sp.TimeoutExpired:
                    proc.terminate()
                    proc.wait(timeout=12)


class WatchedSession(base["Session"]):
    saved = None

    def api(self, path, *args, **params):
        reply = super().api(path, *args, **params)
        if path == "commands/resolve" and reply["http"] == 200 and self.saved is None:
            self.saved = params, reply["body"]
        return reply

    def stop(self):
        # The synthetic provider exits first. The controller must keep the
        # receipt plane alive but may never resume sending or reconnect.
        report = base["until"](lambda: self.api("channel")["body"], lambda r: r["phase"] == "lost", "channel EOF")
        require(report["reason"] == "disconnected" and report["received"] > 0 and report["transmitted"] > 0,
                ("unexpected channel state", report))
        self.api("channel/open", 409, "POST", body={}, expected_code="channel_unavailable")
        self.api("commands/submit", 503, "POST", body={}, key="offline", ifMatch="stale",
                 expected_code="channel_unavailable")
        if self.saved is not None:
            params, original = self.saved
            require(self.api("commands/resolve", **params)["body"] == original, "receipt lost with channel")
        self.channel_report = dict(report, resolvedAfterLoss=self.saved is not None)
        super().stop()


def start_session(app, listener, record, pin):
    s = WatchedSession(app, record["plan"], pin)
    require(s.boot["channel"]["phase"] == "closed" and s.api("channel")["body"]["phase"] == "closed",
            "gate opened before approval")
    listener.settimeout(0.1)
    try:
        listener.accept()
        raise ValueError("early connection")
    except TimeoutError:
        pass
    if pin == PIN:
        path = "nodes/alternate/rules"
        tag = s.api(path)["etag"]
        s.api(path, method="PUT", ifMatch=tag, body={"rules": []})
        require(s.api(path)["body"]["revision"] == 2, "pre-open rule setup")
    s.api("preflight", 503, "POST", body={}, expected_code="channel_unavailable")
    require(s.api("channel/open", method="POST", body={})["body"]["phase"] == "open", "gate open")
    listener.settimeout(5)
    wire, _ = listener.accept()
    s.api("channel/open", 409, "POST", body={}, expected_code="channel_unavailable")
    return s, wire


MULTI_PINS = {
    "inbound": "4a0f5e1abe4517133c70bc7d55390f61648ac4b3ae8d3b61466594c96f4bebba",
    "outbound": "5bcf197036cebe5560d8fc39defe72586719499e179aa523ac4b72a66223bc52",
}
multi = runpy.run_path(str(HERE / "test_multi.py"))


def verify_container(docker, name, image):
    obj, = json.loads(sp.check_output([*docker, "inspect", "--type", "container", name], timeout=10))
    hc = obj["HostConfig"]
    require(obj["Image"] == image and obj["Config"]["User"] == f"{os.getuid()}:{os.getgid()}"
            and hc["ReadonlyRootfs"] and not hc["Privileged"] and hc["NetworkMode"] == "none"
            and not hc["CapAdd"] and "ALL" in hc["CapDrop"] and hc["PidsLimit"] == 128
            and any(o.startswith("no-new-privileges") for o in hc["SecurityOpt"]), "container isolation")
    mounts = {m["Destination"]: m for m in obj["Mounts"] if m["Type"] == "bind"}
    require(set(mounts) == {"/opt/mapsim/runtime", "/profile.json", "/endpoint.json", "/channel"}
            and all(not m["RW"] for m in mounts.values()), "mounts")


@contextlib.contextmanager
def standard(guest, work, wire, direction, fixture):
    initrd = work / "synthetic.cpio"
    peer = support["fixture_command"](guest, initrd, wire, {"endpointDigest": multi["PAIR"]})
    if direction != "duplex":
        peer[-1] += " mapsim.multi=" + multi["PINS"][direction]
    with initrd.open("ab") as stream:
        stream.write(fixture)
    with wire, process(peer, wire, "D1 ") as other:
        yield other


def test(tool, guest, assets, work, direction, image=None, deploy=None, partner=None, fault=None):
    require(hashlib.sha256((guest / "control").read_bytes()).hexdigest() == support["D1_CONTROL"], "Guest")
    sp.run([guest / "control", "preflight"], stdout=sp.DEVNULL, check=True, timeout=10)
    if direction in ("duplex", "policy"):
        pin, fixture_hash = PIN, base["FIXTURE"]
        ep, profile = assets / "examples/endpoint.json", assets / "examples/profile.json"
    else:
        pin, fixture_hash = MULTI_PINS[direction], multi["FIXTURE"]
        ep, profile = work / "endpoint.json", work / "profile.json"
        p, e = multi["cases"]["inputs"](direction)
        ep.write_bytes(e)
        profile.write_bytes(p)
    fixture = (assets / ("duplex.cpio" if direction in ("duplex", "policy") else "multi.cpio")).read_bytes()
    require(hashlib.sha256(fixture).hexdigest() == fixture_hash, "wrong peer")
    flags = ["--profile", profile, "--endpoint", ep, "--peer-mac", MAC]
    record = json.loads(sp.check_output([tool, "plan", *flags], timeout=5))
    require(record["approval"] == pin, "unapproved inputs")
    channel = work / "line"
    channel.mkdir(mode=0o700)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(channel / "peer.sock"))
        os.chmod(channel / "peer.sock", 0o600)
        listener.listen(1)
        args = ["--guest", guest, *flags, "--channel-dir", channel, "--approved", pin]
        if image:
            name = "mapsim-peer-" + secrets.token_hex(10)
            docker = runpy.run_path(str(deploy))["DOCKER"]
            cmd = [sys.executable, "-IB", deploy, "run", "--image", image, "--name", name,
                   "--runtime", guest / "runtime", *flags, "--channel-dir", channel, "--approved", pin]
        else:
            cmd = [tool, "attach", *args]
        with launch(cmd) as app:
            session, wire = start_session(app, listener, record, pin)
            if image:
                verify_container(docker, name, image)
            if direction == "policy":
                with wire:
                    # Only this disposable local pair sees the invalid frame.
                    wire.sendall((60).to_bytes(4, "big") + bytes(60))
                    status = base["until"](lambda: session.api("channel")["body"],
                                           lambda r: r["phase"] == "lost", "policy rejection")
                    require(status["reason"] == "policy" and not status["received"]
                            and not session.api("events")["body"]["events"], "unexpected forwarding")
                    session.api("channel/open", 409, "POST", body={}, expected_code="channel_unavailable")
                    session.channel_report = status
                    base["Session"].stop(session)
                    results = dict(direction="policy")
            else:
                context = (partner(guest, work, wire, direction) if partner else
                           standard(guest, work, wire, direction, fixture))
                with context as other:
                    if fault:
                        require(direction == "duplex" and partner, "expected a dedicated peer")
                        results = fault(session, other)
                    elif direction == "duplex":
                        base["exercise"](session, other)
                        results = dict(direction="duplex")
                    else:
                        lab = multi["Lab"](session, other, direction)
                        results = multi[direction](lab)
                    if partner:
                        results["provider"] = other.evidence(cut=True) if fault else other.evidence()
        if image:
            ids = sp.check_output([*docker, "ps", "-aq", "--filter", "name=^/" + name + "$"], timeout=10)
            require(not ids.strip(), "container left behind")
        print(json.dumps(dict(state="passed", adapter=session.channel_report, docker=bool(image),
                              cleanup="reaped", **results)), flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("tool", type=Path)
    cli.add_argument("guest", type=Path)
    cli.add_argument("assets", type=Path)
    cli.add_argument("--only", choices=("policy", "duplex", "inbound", "outbound"))
    cli.add_argument("--image", help="full local image ID to qualify the Docker launcher")
    cli.add_argument("--deploy", type=Path)
    args = cli.parse_args()
    for direction in ([args.only] if args.only else ("policy", "duplex", "inbound", "outbound")):
        with tempfile.TemporaryDirectory() as tmp:
            test(args.tool.resolve(), args.guest.resolve(), args.assets.resolve(), Path(tmp), direction,
                 args.image, args.deploy or args.assets.resolve() / "deploy.py")
